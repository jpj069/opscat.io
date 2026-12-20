'use strict';
/* End-to-end check for OpsCat Bridge (docs/BRIDGE.md).
 *
 * Deliberately hermetic: the database is a throwaway file and LiveKit is never
 * contacted — access tokens are locally-signed JWTs and the webhook is a
 * locally-signed request, so this runs in CI without network and without a
 * LiveKit server. It boots the real express app on its own port and drives it
 * over HTTP exactly like the browser does (cookie session + CSRF header).
 *
 * Covers: config gating (503), role gating (lead+ vs member), plan matrix,
 * org scoping, the room lifecycle (open/idempotent/close), breakout groups
 * (create/rename/close + lobby fallback), join/move + feed lines, feed
 * pagination, token grants (room, TTL, identity, publish rights), webhook
 * signature verification -> presence mirror, and audit attribution.
 *
 * And the media-server half of close/remove (lib/livekit-rooms.js): a LiveKit
 * RoomService STUB on :3185 records every Twirp call, and each recorded JWT is
 * VERIFIED (HMAC over header.payload with the configured secret, by hand — not
 * by the SDK under test) before its grant is believed. Pinned: DeleteRoom on
 * close, nothing on a breakout close, RemoveParticipant for a removed member /
 * a deactivated account / a webhook arrival who may no longer be there,
 * DeleteRoom on org suspend + delete, nothing for another org's room, and a
 * sidecar answering 500 (retried, then LOGGED without the token) or 401 (not
 * retried) leaving the close itself a 200.
 *
 *   cd server && node e2e-bridge.js
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');

const { chk, until, untilAsync, report, onExit, die } = require('./e2e-lib').harness();

// Environment BEFORE any src/ require — db.js and config.js are singletons.
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'opscat-bridge-'));
process.env.OPSCAT_DATA_DIR = tmp;
onExit(() => fs.rmSync(tmp, { recursive: true, force: true }));
process.env.OPSCAT_SECRET = 'e2e-bridge-secret';
process.env.PORT = '3117';
process.env.OPSCAT_EDITION = 'community';
// The alert-channel round-trip posts to a local stub, and lib/ssrf.js refuses
// private addresses for outbound webhooks. CE-only escape hatch (ignored in
// cloud) — without it the test fails with "target resolves to a private
// address", which is the guard working, not the feature breaking.
process.env.OPSCAT_ALLOW_PRIVATE_TARGETS = '1';
process.env.OPSCAT_LIVEKIT_URL = 'wss://rt.e2e.test';
process.env.OPSCAT_LIVEKIT_API_KEY = 'opscat';
process.env.OPSCAT_LIVEKIT_API_SECRET = 'e2e-livekit-secret-0123456789abcdef';
// The server→sidecar API host (RoomService). Points at the stub below; the
// browser-facing URL above stays a wss:// one, as in production.
process.env.OPSCAT_LIVEKIT_INTERNAL_URL = 'http://127.0.0.1:3185';
process.env.OPSCAT_ADMIN_EMAIL = 'seed-admin@e2e.test';
process.env.OPSCAT_ADMIN_PASSWORD = 'seed-admin-password-1';

require('./src/index.js'); // boots the app on :3117

const { addMembership } = require('./src/db');
// Fixtures and read-back go through the SHIM, so they land in the database
// `run-e2e.js` handed this process in DATABASE_URL — the same one the code under
// test reads. A connection the harness opened for itself would be a different
// session, and a fixture written there surfaces as a foreign-key violation
// several calls later, pointing at the wrong thing entirely.
const q = require('./src/db/shim');
const { hashPassword, now, newId, DEFAULT_ORG_ID } = require('./src/util');
const config = require('./src/config');
const plans = require('./src/plans');
const { AccessToken } = require('livekit-server-sdk');

const BASE = 'http://127.0.0.1:3117';
const PASS = 'e2e-user-password-1';

const decodeJwt = (t) => JSON.parse(Buffer.from(t.split('.')[1], 'base64url').toString());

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

async function login(email) {
  const r = await fetch(`${BASE}/api/auth/login`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, password: PASS }),
  });
  const j = await r.json();
  const cookie = (r.headers.get('set-cookie') || '').split(';')[0];
  return { cookie, csrf: j.csrf, user: j.user, status: r.status };
}

async function call(sess, method, p, body) {
  const headers = { cookie: sess.cookie };
  if (method !== 'GET') { headers['X-OpsCat-CSRF'] = sess.csrf; headers['Content-Type'] = 'application/json'; }
  const r = await fetch(BASE + p, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined });
  let j = null;
  try { j = await r.json(); } catch { /* non-JSON */ }
  return { status: r.status, j };
}

// A signed LiveKit webhook request, exactly like the sidecar sends it: the
// Authorization header is a JWT (API key/secret) carrying the body's sha256.
async function webhook(bodyObj, { tamper = false } = {}) {
  const body = JSON.stringify(bodyObj);
  const at = new AccessToken(config.livekit.apiKey, config.livekit.apiSecret, { identity: '' });
  at.sha256 = crypto.createHash('sha256').update(body).digest('base64');
  const auth = await at.toJwt();
  const sent = tamper ? body.replace(/}$/, ' }') : body;
  const r = await fetch(`${BASE}/api/hooks/livekit`, {
    method: 'POST', headers: { 'Content-Type': 'application/webhook+json', Authorization: auth }, body: sent,
  });
  let j = null;
  try { j = await r.json(); } catch { /* non-JSON */ }
  return { status: r.status, j };
}

// ── LiveKit RoomService stub ──────────────────────────────────────────────
// Records every call; `lk.status` is what it answers. The JWT is verified here
// with node's crypto against the configured secret, so a token signed with
// anything else — or not signed at all — records sigOk:false.
const LK_SECRET = process.env.OPSCAT_LIVEKIT_API_SECRET;
const lk = { status: 200, reqs: [] };
function verifyJwt(auth) {
  const m = /^Bearer ([\w-]+)\.([\w-]+)\.([\w-]+)$/.exec(auth || '');
  if (!m) return { sigOk: false, claims: null };
  let header;
  let claims;
  try {
    header = JSON.parse(Buffer.from(m[1], 'base64url').toString());
    claims = JSON.parse(Buffer.from(m[2], 'base64url').toString());
  } catch { return { sigOk: false, claims: null }; }
  const want = crypto.createHmac('sha256', LK_SECRET).update(`${m[1]}.${m[2]}`).digest();
  const got = Buffer.from(m[3], 'base64url');
  const sigOk = header.alg === 'HS256' && got.length === want.length && crypto.timingSafeEqual(got, want);
  return { sigOk, claims };
}
const lkStub = require('http').createServer((rq, rs) => {
  let buf = '';
  rq.on('data', (c) => { buf += c; });
  rq.on('end', () => {
    let body = null;
    try { body = JSON.parse(buf); } catch { /* recorded as null */ }
    const method = (/^\/twirp\/livekit\.RoomService\/(\w+)$/.exec(rq.url || '') || [])[1] || `?${rq.url}`;
    lk.reqs.push({ method, body, ...verifyJwt(rq.headers.authorization), status: lk.status });
    rs.statusCode = lk.status;
    rs.setHeader('content-type', 'application/json');
    rs.end(lk.status === 200 ? '{}' : JSON.stringify({ code: lk.status === 401 ? 'unauthenticated' : 'internal', msg: 'stub says no' }));
  });
});
// What the app logs: the failure has to be visible, and must not carry the key.
const errLines = [];
const origErr = console.error;
console.error = (...a) => { errLines.push(a.map(String).join(' ')); origErr(...a); };

async function waitForServer() {
  for (let i = 0; i < 50; i++) {
    try {
      const r = await fetch(`${BASE}/api/health`);
      if (r.ok) return true;
    } catch { /* not yet */ }
    await new Promise((res) => setTimeout(res, 100));
  }
  return false;
}

async function main() {
  chk('server boots and answers /api/health', await waitForServer());
  await new Promise((r) => lkStub.listen(3185, '127.0.0.1', r));
  onExit(() => lkStub.close());
  const media = require('./src/lib/livekit-rooms');
  const nm = (orgId, id) => `br-${orgId}-${id}`;
  const since = (mark) => lk.reqs.slice(mark);

  // ── fixtures ──────────────────────────────────────────────────────────────
  const otherOrgId = newId();
  await q.prepare(`INSERT INTO organizations (id, name, slug, plan, status, created_at)
    VALUES (?, 'Other Org', 'other', 'enterprise', 'active', ?)`).run(otherOrgId, now());
  const lead = await mkUser('lead@e2e.test', 'lead', DEFAULT_ORG_ID);
  const member = await mkUser('member@e2e.test', 'analyst', DEFAULT_ORG_ID); // analyst = lowest role
  await mkUser('outsider@e2e.test', 'admin', otherOrgId);
  const incId = Number(await q.prepare(`INSERT INTO incidents (org_id, title, severity, status, started_at)
    VALUES (?, 'Checkout API 500s', 85, 'investigating', ?)`).insert(DEFAULT_ORG_ID, now()));
  const L = await login('lead@e2e.test');
  const M = await login('member@e2e.test');
  const O = await login('outsider@e2e.test');
  chk('logins issue session + csrf', !!(L.cookie && L.csrf && M.cookie && O.cookie),
    `statuses ${L.status}/${M.status}/${O.status}`);

  // ── gates ─────────────────────────────────────────────────────────────────
  const anon = await fetch(`${BASE}/api/incidents/${incId}/room`);
  chk('no session -> 401', anon.status === 401, `got ${anon.status}`);

  const savedUrl = config.livekit.url;
  config.livekit.url = '';
  const un = await call(M, 'GET', `/api/incidents/${incId}/room`);
  chk('unconfigured -> 503 "bridge not configured"', un.status === 503 && /not configured/.test(un.j?.error || ''),
    `got ${un.status} ${JSON.stringify(un.j)}`);
  config.livekit.url = savedUrl;

  chk('plan matrix: bridge on business+enterprise only',
    plans.PLANS.business.features.includes('bridge')
    && plans.PLANS.enterprise.features.includes('bridge')
    && !plans.PLANS.free.features.includes('bridge')
    && !plans.PLANS.pro.features.includes('bridge'));

  // ── lifecycle ─────────────────────────────────────────────────────────────
  const denied = await call(M, 'POST', `/api/incidents/${incId}/room`);
  chk('member cannot open (lead+) -> 403', denied.status === 403, `got ${denied.status}`);

  const opened = await call(L, 'POST', `/api/incidents/${incId}/room`);
  const roomId = opened.j?.room?.id;
  chk('lead opens the bridge', opened.status === 200 && !!roomId, `got ${opened.status}`);
  chk('room state shape', opened.j?.room?.status === 'open' && opened.j?.room?.transcription === true
    && Array.isArray(opened.j?.groups) && Array.isArray(opened.j?.participants), JSON.stringify(opened.j?.room));
  chk('livekit pointer uses br-<org>-<id>', opened.j?.livekit?.room === `br-${DEFAULT_ORG_ID}-${roomId}`
    && opened.j?.livekit?.url === 'wss://rt.e2e.test', JSON.stringify(opened.j?.livekit));

  const again = await call(L, 'POST', `/api/incidents/${incId}/room`);
  chk('open is idempotent (same room)', again.j?.room?.id === roomId, `got ${again.j?.room?.id}`);
  const feed0 = await call(M, 'GET', `/api/room/${roomId}/feed`);
  chk('exactly one "opened the Bridge" feed line',
    feed0.j?.items.filter((i) => /opened the Bridge/.test(i.body)).length === 1);
  /* Waited: `audit()` is fire-and-forget, so the row lands after the response. */
  chk('audit row bridge_open names the incident',
    !!await untilAsync(() => q.prepare(`SELECT 1 FROM audit_log WHERE org_id = ? AND user_id = ? AND action = 'bridge_open'
      AND detail LIKE ?`).get(DEFAULT_ORG_ID, lead.id, `%INC-${2000 + incId}%`)));

  const peek = await call(M, 'GET', `/api/incidents/${incId}/room`);
  chk('member peek sees the room', peek.j?.room?.id === roomId);
  const foreign = await call(O, 'GET', `/api/room/${roomId}`);
  chk('other org -> 404 (scoping)', foreign.status === 404, `got ${foreign.status}`);
  const missing = await call(M, 'GET', '/api/incidents/999999/room');
  chk('unknown incident -> 404', missing.status === 404, `got ${missing.status}`);

  // ── token ─────────────────────────────────────────────────────────────────
  const tok = await call(M, 'POST', `/api/room/${roomId}/token`);
  chk('member gets an access token', tok.status === 200 && !!tok.j?.token, `got ${tok.status}`);
  const claims = tok.j?.token ? decodeJwt(tok.j.token) : {};
  chk('token identity is the user id', claims.sub === String(member.id), JSON.stringify(claims.sub));
  chk('token grants join+publish on exactly this room',
    claims.video?.room === `br-${DEFAULT_ORG_ID}-${roomId}` && claims.video?.roomJoin === true
    && claims.video?.canPublish === true && claims.video?.canSubscribe === true,
    JSON.stringify(claims.video));
  // the SDK signs exp but no iat — measure against the wall clock instead
  const nowS = Math.floor(Date.now() / 1000);
  chk('token TTL is 15 minutes', claims.exp > nowS + 880 && claims.exp <= nowS + 920,
    `exp in ${claims.exp - nowS}s`);

  // ── breakouts + join + feed ───────────────────────────────────────────────
  const g1 = await call(M, 'POST', `/api/room/${roomId}/groups`, { name: 'DB' });
  const g2 = await call(M, 'POST', `/api/room/${roomId}/groups`, { name: 'Network' });
  chk('members create breakouts', g1.status === 200 && g2.status === 200);
  chk('group colors cycle the palette', g1.j?.group?.color === '#388bfd' && g2.j?.group?.color === '#a371f7',
    `${g1.j?.group?.color} / ${g2.j?.group?.color}`);
  const badName = await call(M, 'POST', `/api/room/${roomId}/groups`, { name: 'x'.repeat(61) });
  chk('over-long group name -> 400', badName.status === 400, `got ${badName.status}`);

  const join1 = await call(M, 'POST', `/api/room/${roomId}/join`, { groupId: g1.j.group.id });
  chk('join a breakout', join1.status === 200 && join1.j?.groupId === g1.j.group.id);
  let feed = await call(M, 'GET', `/api/room/${roomId}/feed`);
  chk('feed line: joined <group>', feed.j.items.some((i) => /member joined DB/.test(i.body)));

  const move = await call(M, 'POST', `/api/room/${roomId}/join`, { groupId: null });
  chk('move to the lobby', move.status === 200 && move.j?.groupId === null);
  feed = await call(M, 'GET', `/api/room/${roomId}/feed`);
  chk('feed line: moved to the Lobby', feed.j.items.some((i) => /member moved to the Lobby/.test(i.body)));

  const rn = await call(M, 'PATCH', `/api/room/${roomId}/groups/${g1.j.group.id}`, { name: 'DB / Replication' });
  chk('rename breakout', rn.j?.group?.name === 'DB / Replication');

  // close a group somebody is in -> they fall back to the lobby
  await call(M, 'POST', `/api/room/${roomId}/join`, { groupId: g2.j.group.id });
  const gClose = await call(M, 'PATCH', `/api/room/${roomId}/groups/${g2.j.group.id}`, { closed: true });
  chk('close breakout', gClose.status === 200 && !!gClose.j?.group?.closed_at);
  const pRow = await q.prepare('SELECT group_id FROM bridge_participants WHERE room_id = ? AND user_id = ?')
    .get(roomId, member.id);
  chk('closing a breakout drops members to the lobby', pRow && pRow.group_id === null, JSON.stringify(pRow));
  const joinClosed = await call(M, 'POST', `/api/room/${roomId}/join`, { groupId: g2.j.group.id });
  chk('joining a closed breakout -> 404', joinClosed.status === 404, `got ${joinClosed.status}`);

  const all = (await call(M, 'GET', `/api/room/${roomId}/feed?limit=500`)).j.items;
  const page1 = (await call(M, 'GET', `/api/room/${roomId}/feed?limit=2`)).j.items;
  const page2 = (await call(M, 'GET', `/api/room/${roomId}/feed?after=${all[0].id}&limit=500`)).j.items;
  chk('feed tail limit works', page1.length === 2 && page1[0].id < page1[1].id);
  chk('feed after-cursor pages forward', page2.length === all.length - 1 && page2.every((i) => i.id > all[0].id));

  // ── transcription (phase 2, chunked mode) ─────────────────────────────────
  // A local OpenAI-shaped /audio/transcriptions stub keeps this hermetic.
  const http = require('http');
  const voiceMod = require('./src/voice');
  let insightGroupId = null; // set right before the analyzer test below
  const sttStub = http.createServer((rq, rs) => {
    let n = 0;
    rq.on('data', (c) => { n += c.length; });
    rq.on('end', () => {
      rs.setHeader('content-type', 'application/json');
      if ((rq.url || '').includes('/chat/completions')) {
        // fenced on purpose — the analyzer must strip markdown around JSON
        const content = '```json\n' + JSON.stringify({ insights: [{ severity: 'critical',
          groupId: insightGroupId,
          body: 'db three is the root cause — replication lag since deploy 78d3ae2' }] }) + '\n```';
        rs.end(JSON.stringify({ choices: [{ message: { content } }] }));
      } else {
        rs.end(JSON.stringify({ text: n > 500 ? 'db three replication is lagging' : '' }));
      }
    });
  });
  await new Promise((r) => sttStub.listen(0, '127.0.0.1', r));
  const audio = Buffer.alloc(4000, 7);
  const postAudio = async (sess, p, bytes) => {
    const r = await fetch(BASE + p, { method: 'POST', body: bytes,
      headers: { cookie: sess.cookie, 'X-OpsCat-CSRF': sess.csrf, 'Content-Type': 'audio/webm' } });
    let j = null;
    try { j = await r.json(); } catch { /* non-JSON */ }
    return { status: r.status, j };
  };

  const preStt = await call(M, 'GET', `/api/room/${roomId}`);
  chk('roomState.stt is false without a provider', preStt.j?.stt === false, JSON.stringify(preStt.j?.stt));
  const noProv = await postAudio(M, `/api/room/${roomId}/transcribe`, audio);
  chk('transcribe without provider -> 503', noProv.status === 503, `got ${noProv.status}`);

  voiceMod.saveOrgConfig(DEFAULT_ORG_ID, { baseUrl: `http://127.0.0.1:${sttStub.address().port}`,
    model: 'whisper-e2e', apiKey: 'stt-key' });
  const postStt = await call(M, 'GET', `/api/room/${roomId}`);
  chk('roomState.stt flips true once configured', postStt.j?.stt === true, JSON.stringify(postStt.j?.stt));

  await call(M, 'POST', `/api/room/${roomId}/join`, { groupId: g1.j.group.id });
  const tr = await postAudio(M, `/api/room/${roomId}/transcribe?dur=1200`, audio);
  chk('speech chunk becomes a transcript', tr.status === 200 && tr.j?.text === 'db three replication is lagging',
    `got ${tr.status} ${JSON.stringify(tr.j)}`);
  feed = await call(M, 'GET', `/api/room/${roomId}/feed?limit=500`);
  const trItem = feed.j.items.find((i) => i.kind === 'transcript');
  chk('transcript feed line carries speaker + group + duration',
    !!trItem && trItem.user_id === member.id && trItem.group_id === g1.j.group.id
    && trItem.meta?.durMs === 1200, JSON.stringify(trItem));
  const tiny = await postAudio(M, `/api/room/${roomId}/transcribe`, Buffer.alloc(200));
  chk('sub-size blip -> 400', tiny.status === 400, `got ${tiny.status}`);

  const vLead = await call(L, 'GET', '/api/admin/voice');
  chk('lead is below admin for voice settings', vLead.status === 403, `got ${vLead.status}`);
  await mkUser('orgadmin@e2e.test', 'admin', DEFAULT_ORG_ID);
  const A = await login('orgadmin@e2e.test');
  const vGet = await call(A, 'GET', '/api/admin/voice');
  chk('admin voice status: config visible, key masked',
    vGet.status === 200 && vGet.j?.org?.hasKey === true
    && !JSON.stringify(vGet.j).includes('stt-key'), JSON.stringify(vGet.j));
  const vTest = await call(A, 'POST', '/api/admin/voice/test');
  chk('voice Test button round-trips the provider (tone WAV)',
    vTest.status === 200 && vTest.j?.ok === true && vTest.j?.source === 'org'
    && vTest.j?.model === 'whisper-e2e' && vTest.j?.latencyMs >= 0, JSON.stringify(vTest.j));

  // ── send-test-alert (rules test-fire; webhook channel vs the local stub) ──
  const ruleMk = await call(L, 'POST', '/api/rules', { name: 'e2e test rule', channel: 'webhook',
    severityMin: 60, cooldownM: 15, recipients: [`http://127.0.0.1:${sttStub.address().port}/hook`] });
  chk('rule created for test-fire', ruleMk.status === 200 && !!ruleMk.j?.id, JSON.stringify(ruleMk.j));
  const tf = await call(L, 'POST', `/api/rules/${ruleMk.j.id}/test`);
  chk('test alert round-trips the webhook channel',
    tf.status === 200 && tf.j?.ok === true && tf.j?.channel === 'webhook' && tf.j?.latencyMs >= 0,
    `got ${tf.status} ${JSON.stringify(tf.j)}`);
  const notifList = await call(L, 'GET', '/api/notifications');
  chk('test-fire lands in the notification log tagged (test)',
    JSON.stringify(notifList.j || []).includes('(test)'), JSON.stringify((notifList.j || [])[0]));
  const tfDenied = await call(M, 'POST', `/api/rules/${ruleMk.j.id}/test`);
  chk('analyst cannot test-fire (lead+)', tfDenied.status === 403, `got ${tfDenied.status}`);
  const tfMissing = await call(L, 'POST', '/api/rules/999999/test');
  chk('test-fire on unknown rule -> 404', tfMissing.status === 404, `got ${tfMissing.status}`);

  // ── phase 3: insight analyzer (LLM stub behind the same local server) ─────
  require('./src/llm').saveOrgConfig(DEFAULT_ORG_ID, { baseUrl: `http://127.0.0.1:${sttStub.address().port}`,
    model: 'llm-e2e', apiKey: 'llm-key' });
  insightGroupId = g1.j.group.id;
  await postAudio(M, `/api/room/${roomId}/transcribe?dur=900`, audio); // 2nd transcript -> above the quiet gate
  const bi = require('./src/engine/bridge-insights');
  await bi.runOnce();
  feed = await call(M, 'GET', `/api/room/${roomId}/feed?limit=500`);
  const insight = feed.j.items.find((i) => i.kind === 'insight');
  chk('analyzer writes a critical insight with group attribution',
    !!insight && insight.severity === 'critical' && insight.group_id === g1.j.group.id
    && insight.user_id === null && /root cause/.test(insight.body), JSON.stringify(insight));
  const ptr = await q.prepare('SELECT analyzed_feed_id FROM bridges WHERE id = ?').get(roomId);
  chk('analyzed_feed_id pointer advanced (window never billed twice)',
    !!ptr && ptr.analyzed_feed_id > 0, JSON.stringify(ptr));
  const nInsights = feed.j.items.filter((i) => i.kind === 'insight').length;
  await bi.runOnce(); // nothing new was said -> quiet gate
  const feedQ = await call(M, 'GET', `/api/room/${roomId}/feed?limit=500`);
  chk('quiet room -> no duplicate insights',
    feedQ.j.items.filter((i) => i.kind === 'insight').length === nInsights);
  const notifBI = await call(L, 'GET', '/api/notifications');
  chk('critical insight pushed through the alert rules',
    JSON.stringify(notifBI.j || []).includes('(bridge insight)'),
    JSON.stringify((notifBI.j || [])[0]));

  // ── webhook -> presence mirror ────────────────────────────────────────────
  const evJoin = { event: 'participant_joined', room: { name: `br-${DEFAULT_ORG_ID}-${roomId}` },
    participant: { identity: String(member.id) } };
  const wj = await webhook(evJoin);
  chk('signed participant_joined accepted', wj.status === 200 && wj.j?.ok === true, `got ${wj.status}`);
  let conn = await q.prepare('SELECT connected FROM bridge_participants WHERE room_id = ? AND user_id = ?')
    .get(roomId, member.id);
  chk('presence: connected = 1', conn?.connected === 1, JSON.stringify(conn));
  feed = await call(M, 'GET', `/api/room/${roomId}/feed`);
  chk('feed line: connected', feed.j.items.some((i) => /member connected/.test(i.body)));

  const ws = await webhook({ event: 'track_published', room: { name: `br-${DEFAULT_ORG_ID}-${roomId}` },
    participant: { identity: String(member.id) }, track: { source: 'SCREEN_SHARE' } });
  chk('track_published (screen share) accepted', ws.status === 200);
  feed = await call(M, 'GET', `/api/room/${roomId}/feed`);
  chk('feed line: started sharing', feed.j.items.some((i) => /member started sharing/.test(i.body)));

  const wl = await webhook({ event: 'participant_left', room: { name: `br-${DEFAULT_ORG_ID}-${roomId}` },
    participant: { identity: String(member.id) } });
  chk('participant_left accepted', wl.status === 200);
  conn = await q.prepare('SELECT connected, left_at FROM bridge_participants WHERE room_id = ? AND user_id = ?')
    .get(roomId, member.id);
  chk('presence: connected = 0 with left_at', conn?.connected === 0 && conn?.left_at > 0, JSON.stringify(conn));

  const tampered = await webhook(evJoin, { tamper: true });
  chk('tampered body -> 401 bad signature', tampered.status === 401, `got ${tampered.status}`);
  const unsigned = await fetch(`${BASE}/api/hooks/livekit`, {
    method: 'POST', headers: { 'Content-Type': 'application/webhook+json' }, body: '{}',
  });
  chk('missing signature -> 401', unsigned.status === 401, `got ${unsigned.status}`);
  const foreignRoom = await webhook({ event: 'participant_joined', room: { name: 'br-9-999' },
    participant: { identity: String(member.id) } });
  chk('unknown room is ignored politely', foreignRoom.status === 200 && foreignRoom.j?.ok === true);

  // ── close ─────────────────────────────────────────────────────────────────
  const cDenied = await call(M, 'POST', `/api/room/${roomId}/close`);
  chk('member cannot close -> 403', cDenied.status === 403, `got ${cDenied.status}`);
  // Everything above — the breakout close, a refused close, an allowed member
  // connecting — must have left LiveKit alone. A DeleteRoom for a breakout
  // would hang up the whole war room: a breakout is not a media room.
  chk('nothing reached LiveKit before the first close (breakout close and refused close included)',
    lk.reqs.length === 0, JSON.stringify(lk.reqs.map((r) => [r.method, r.body])));
  const closed = await call(L, 'POST', `/api/room/${roomId}/close`);
  chk('lead closes the bridge', closed.status === 200 && closed.j?.ok === true);
  const del1 = await until(() => lk.reqs.find((r) => r.method === 'DeleteRoom'
    && r.body?.room === nm(DEFAULT_ORG_ID, roomId)));
  chk('close sends LiveKit DeleteRoom for exactly this room',
    !!del1 && lk.reqs.length === 1, JSON.stringify(lk.reqs.map((r) => [r.method, r.body])));
  chk('…with a JWT that verifies against the configured API secret', !!del1 && del1.sigOk === true);
  const dv = (del1 && del1.claims && del1.claims.video) || {};
  const nowLk = Math.floor(Date.now() / 1000);
  chk('…granting roomCreate + roomAdmin on THIS room only, for about a minute, joining nothing',
    dv.roomCreate === true && dv.roomAdmin === true && dv.room === nm(DEFAULT_ORG_ID, roomId) && !dv.roomJoin
    && del1.claims.iss === 'opscat' && del1.claims.exp > nowLk && del1.claims.exp <= nowLk + 70,
    JSON.stringify(del1 && del1.claims));
  const st = await call(M, 'GET', `/api/room/${roomId}`);
  chk('room reads closed', st.j?.room?.status === 'closed' && st.j?.room?.closedAt > 0);
  const tokClosed = await call(M, 'POST', `/api/room/${roomId}/token`);
  chk('token on a closed room -> 409', tokClosed.status === 409, `got ${tokClosed.status}`);
  const joinClosedRoom = await call(M, 'POST', `/api/room/${roomId}/join`, { groupId: null });
  chk('join on a closed room -> 409', joinClosedRoom.status === 409, `got ${joinClosedRoom.status}`);
  const gClosedRoom = await call(M, 'POST', `/api/room/${roomId}/groups`, { name: 'late' });
  chk('new breakout on a closed room -> 409', gClosedRoom.status === 409, `got ${gClosedRoom.status}`);
  const trClosed = await postAudio(M, `/api/room/${roomId}/transcribe`, audio);
  chk('transcribe on a closed room -> 409', trClosed.status === 409, `got ${trClosed.status}`);
  await call(L, 'POST', `/api/room/${roomId}/close`);
  feed = await call(M, 'GET', `/api/room/${roomId}/feed?limit=500`);
  chk('close is idempotent (one feed line)',
    feed.j.items.filter((i) => /closed the Bridge/.test(i.body)).length === 1);
  chk('audit row bridge_close exists',
    !!await untilAsync(() => q.prepare(`SELECT 1 FROM audit_log WHERE org_id = ? AND user_id = ? AND action = 'bridge_close'`)
      .get(DEFAULT_ORG_ID, lead.id)));

  // Joining a closed bridge recreates the LiveKit room (rooms are made on
  // join) — with a token issued before the close, or after a DeleteRoom that
  // never arrived. The webhook guard deletes it again and mirrors nothing.
  const connLines = async () => (await call(M, 'GET', `/api/room/${roomId}/feed?limit=500`)).j.items
    .filter((i) => /member connected/.test(i.body)).length;
  const connBefore = await connLines();
  let mark = lk.reqs.length;
  const lateJoin = await webhook(evJoin);
  chk('a join into a CLOSED bridge is answered 200', lateJoin.status === 200, `got ${lateJoin.status}`);
  chk('…and deletes the LiveKit room again',
    !!await until(() => since(mark).find((r) => r.method === 'DeleteRoom' && r.body?.room === nm(DEFAULT_ORG_ID, roomId))));
  conn = await q.prepare('SELECT connected FROM bridge_participants WHERE room_id = ? AND user_id = ?').get(roomId, member.id);
  chk('…without mirroring the arrival into presence or the feed',
    conn?.connected === 0 && (await connLines()) === connBefore, `${JSON.stringify(conn)} lines ${connBefore}`);

  // ── browser-side headers: CSP + Permissions-Policy must carry the Bridge ──
  // The class of bug nothing else catches: server green, browser refuses the
  // signal WebSocket (connect-src) or the microphone (Permissions-Policy).
  const hdr = await fetch(`${BASE}/api/health`);
  const csp = hdr.headers.get('content-security-policy') || '';
  const perm = hdr.headers.get('permissions-policy') || '';
  chk('CSP connect-src names the LiveKit origin (wss + https twin)',
    /connect-src [^;]*wss:\/\/rt\.e2e\.test/.test(csp) && /connect-src [^;]*https:\/\/rt\.e2e\.test/.test(csp), csp);
  chk('Permissions-Policy allows the microphone for self',
    perm.includes('microphone=(self)'), perm);

  // ── SSE stream answers with the right content type ────────────────────────
  const ac = new AbortController();
  const sse = await fetch(`${BASE}/api/stream`, { headers: { cookie: M.cookie }, signal: ac.signal });
  chk('SSE stream is served', sse.status === 200
    && /text\/event-stream/.test(sse.headers.get('content-type') || ''), sse.headers.get('content-type') || '');
  ac.abort();

  // ── bounds: breakouts, chunk size, the transcription switch, the test button ─
  // Fresh sessions: the ones above have spent most of their per-session bucket.
  const L2 = await login('lead@e2e.test');
  const M2 = await login('member@e2e.test');
  const A2 = await login('orgadmin@e2e.test');
  const mkIncident = async (title) => Number(await q.prepare(`INSERT INTO incidents (org_id, title, severity, status, started_at)
    VALUES (?, ?, 70, 'investigating', ?)`).insert(DEFAULT_ORG_ID, title, now()));
  const room2 = (await call(L2, 'POST', `/api/incidents/${await mkIncident('Second')}/room`)).j?.room?.id;
  chk('a second room opens for the bounds section', !!room2);
  const made = [];
  for (let i = 0; i < 21; i++) {
    // eslint-disable-next-line no-await-in-loop
    made.push((await call(M2, 'POST', `/api/room/${room2}/groups`, { name: `G${i}` })).status);
  }
  chk('a room takes twenty breakouts and refuses the twenty-first',
    made.slice(0, 20).every((x) => x === 200) && made[20] === 409, made.join(','));
  chk('…and no twenty-first row was written',
    Number((await q.prepare('SELECT COUNT(*) c FROM bridge_groups WHERE room_id = ?').get(room2)).c) === 20);

  const big = await postAudio(M2, `/api/room/${room2}/transcribe`, Buffer.alloc(1200 * 1024, 7));
  chk('a speech chunk over 1 MB is refused before it is read', big.status === 413, `got ${big.status}`);

  // The switch the schema has always described and no request could set.
  const badTx = await call(A2, 'PATCH', '/api/admin/settings', { bridge_transcription: 'maybe' });
  chk('bridge_transcription takes "0" or "1" and nothing else', badTx.status === 400, `got ${badTx.status}`);
  const offTx = await call(A2, 'PATCH', '/api/admin/settings', { bridge_transcription: '0' });
  chk('an admin can switch the live transcript off', offTx.status === 200, `got ${offTx.status} ${JSON.stringify(offTx.j)}`);
  chk('…and reads the switch back',
    (await call(A2, 'GET', '/api/admin/settings')).j?.bridge_transcription === '0');
  const quiet = await call(L2, 'POST', `/api/incidents/${await mkIncident('Third')}/room`);
  chk('a room opened afterwards has transcription off', quiet.j?.room?.transcription === false,
    JSON.stringify(quiet.j?.room));
  const refusedTx = await postAudio(M2, `/api/room/${quiet.j?.room?.id}/transcribe`, audio);
  chk('…and takes no speech', refusedTx.status === 409, `got ${refusedTx.status}`);
  chk('the room that was already open keeps its setting',
    (await call(M2, 'GET', `/api/room/${room2}`)).j?.room?.transcription === true);
  await call(A2, 'PATCH', '/api/admin/settings', { bridge_transcription: '1' });

  // On the platform's key a day has an allowance; on the organization's own it
  // has none. Enforcement is switched on around these checks — this file runs
  // in the community edition, where a self-hoster's "platform" key is their own.
  const sttPort = sttStub.address().port;
  await voiceMod.savePlatformConfig({ baseUrl: `http://127.0.0.1:${sttPort}`, model: 'whisper-platform', apiKey: 'pf-key' });
  await voiceMod.saveOrgConfig(DEFAULT_ORG_ID, { baseUrl: '', model: '', apiKey: '' });
  await q.prepare("UPDATE organizations SET plan = 'enterprise' WHERE id = ?").run(DEFAULT_ORG_ID);
  plans.setEnforce(true);
  plans._resetSttBudget();
  plans.takePlatformStt(DEFAULT_ORG_ID, plans.STT_PLATFORM_CHUNKS_PER_DAY - 1);
  const lastOne = await postAudio(M2, `/api/room/${room2}/transcribe`, audio);
  chk('on the platform key the last chunk of the day is transcribed', lastOne.status === 200, `got ${lastOne.status} ${JSON.stringify(lastOne.j)}`);
  const feedBefore = Number((await q.prepare("SELECT COUNT(*) c FROM bridge_feed WHERE room_id = ? AND kind = 'transcript'").get(room2)).c);
  const overDay = await postAudio(M2, `/api/room/${room2}/transcribe`, audio);
  chk('…and the next one is refused, saying what to do about it',
    overDay.status === 429 && /own speech-to-text key/.test(overDay.j?.error || ''), `got ${overDay.status} ${overDay.j?.error}`);
  chk('…with nothing written to the feed',
    Number((await q.prepare("SELECT COUNT(*) c FROM bridge_feed WHERE room_id = ? AND kind = 'transcript'").get(room2)).c) === feedBefore);
  await voiceMod.saveOrgConfig(DEFAULT_ORG_ID, { baseUrl: `http://127.0.0.1:${sttPort}`, model: 'whisper-e2e', apiKey: 'stt-key' });
  const ownKey = await postAudio(M2, `/api/room/${room2}/transcribe`, audio);
  chk('with its own key the organization is not asked about the allowance', ownKey.status === 200, `got ${ownKey.status}`);
  plans.setEnforce(false);
  plans._resetSttBudget();

  // The test buttons spend a real request on the effective key.
  const tests = [];
  for (let i = 0; i < 4; i++) {
    // eslint-disable-next-line no-await-in-loop
    tests.push((await call(A2, 'POST', i % 2 ? '/api/admin/voice/test' : '/api/admin/ai/test')).status);
  }
  chk('the AI and voice test buttons share a small allowance per organization',
    tests.filter((x) => x === 429).length >= 2 && tests[3] === 429, tests.join(','));

  // ── the media server: removals, other tenants, suspend/delete, failures ──
  // The sessions of the bounds section still have room in their API bucket,
  // and the sign-in limiter (10 a minute per address) has room for one more:
  // the platform operator's, below.
  const A3 = A2;
  const L3 = L2;
  const O3 = O;
  const outsider = { id: O.user?.id };
  const quietId = quiet.j?.room?.id;
  const openDefault = [nm(DEFAULT_ORG_ID, room2), nm(DEFAULT_ORG_ID, quietId)].sort();
  const mkBridge = async (orgId, title) => {
    const inc = Number(await q.prepare(`INSERT INTO incidents (org_id, title, severity, status, started_at)
      VALUES (?, ?, 70, 'investigating', ?)`).insert(orgId, title, now()));
    return Number(await q.prepare(`INSERT INTO bridges (org_id, incident_id, status, transcription, created_at)
      VALUES (?, ?, 'open', 0, ?)`).insert(orgId, inc, now()));
  };
  const oRoomA = await mkBridge(otherOrgId, 'Other A');
  const oRoomB = await mkBridge(otherOrgId, 'Other B');
  const guest = await mkUser('guest@e2e.test', 'analyst', DEFAULT_ORG_ID);
  await addMembership(guest.id, otherOrgId, 'analyst');
  const solo = await mkUser('solo@e2e.test', 'analyst', DEFAULT_ORG_ID);
  const root = await mkUser('root@e2e.test', 'admin', DEFAULT_ORG_ID);
  await q.prepare('UPDATE users SET is_super_admin = 1 WHERE id = ?').run(root.id);
  // The platform console (routes/superadmin.js) is Enterprise and is not in
  // the community build of this file; its suspend/delete checks run only where
  // it exists, and say so where it does not.
  const hasConsole = fs.existsSync(path.join(__dirname, 'src', 'routes', 'superadmin.js'));
  const R = hasConsole ? await login('root@e2e.test') : null;
  if (hasConsole) chk('a platform operator signs in for the suspend/delete checks', !!R.cookie && !!R.csrf, `status ${R.status}`);
  const rmFor = (reqs, identity) => reqs.filter((r) => r.method === 'RemoveParticipant' && r.body?.identity === identity);
  const roomsOf = (reqs) => reqs.map((r) => r.body?.room).sort();

  // Another org's room id, typed into this org's URL: 404, and nothing sent.
  // The sentinel is a legitimate close the outsider makes in THEIR org right
  // after — once it has arrived, a stray from the refused one would have too.
  mark = lk.reqs.length;
  const xClose = await call(O3, 'POST', `/api/room/${room2}/close`);
  chk('closing another org\'s room -> 404', xClose.status === 404, `got ${xClose.status}`);
  const ownClose = await call(O3, 'POST', `/api/room/${oRoomA}/close`);
  chk('…the outsider closes a room of their own org', ownClose.status === 200, `got ${ownClose.status}`);
  await until(() => since(mark).some((r) => r.body?.room === nm(otherOrgId, oRoomA)));
  chk('…and LiveKit hears about THAT room only — nothing names the foreign one',
    since(mark).length === 1 && since(mark)[0].method === 'DeleteRoom' && since(mark)[0].body.room === nm(otherOrgId, oRoomA),
    JSON.stringify(since(mark).map((r) => [r.method, r.body])));
  chk('…and the foreign room is still open in the database',
    (await q.prepare('SELECT status FROM bridges WHERE id = ?').get(room2))?.status === 'open');

  // Removing a member from THIS org disconnects them from this org's open rooms.
  mark = lk.reqs.length;
  const rmv = await call(A3, 'PATCH', `/api/admin/users/${guest.id}`, { remove: true });
  chk('an admin removes a member who belongs elsewhere too', rmv.status === 200 && rmv.j?.removed === true,
    `got ${rmv.status} ${JSON.stringify(rmv.j)}`);
  await until(() => rmFor(since(mark), guest.id).length >= 2);
  const gReqs = rmFor(since(mark), guest.id);
  chk('…RemoveParticipant for them in every open room of this org, and no other room',
    JSON.stringify(roomsOf(gReqs)) === JSON.stringify(openDefault) && since(mark).length === gReqs.length,
    JSON.stringify(since(mark).map((r) => [r.method, r.body])));
  chk('…each with a verified JWT granting roomAdmin on that room only (no roomCreate)',
    gReqs.length === 2 && gReqs.every((r) => r.sigOk && r.claims?.video?.roomAdmin === true
      && r.claims.video.room === r.body.room && !r.claims.video.roomCreate && !r.claims.video.roomJoin),
    JSON.stringify(gReqs.map((r) => r.claims)));

  // Deactivating an account is global, so is its media: every org it is a
  // member of, AND any room it is recorded in without a membership (how a
  // platform operator acting in a customer's org appears). The second half is
  // a fixture row in the other org's room, where solo holds no membership.
  await q.prepare(`INSERT INTO bridge_participants (room_id, user_id, group_id, connected, joined_at, last_seen)
    VALUES (?, ?, NULL, 1, ?, ?)`).run(oRoomB, solo.id, now(), now());
  mark = lk.reqs.length;
  const deact = await call(A3, 'PATCH', `/api/admin/users/${solo.id}`, { active: false });
  chk('an admin deactivates an account of their own org', deact.status === 200, `got ${deact.status} ${JSON.stringify(deact.j)}`);
  await until(() => rmFor(since(mark), solo.id).length >= 3);
  chk('…RemoveParticipant for it in every open room it can reach — its org\'s, and the one it is recorded in',
    JSON.stringify(roomsOf(rmFor(since(mark), solo.id))) === JSON.stringify([...openDefault, nm(otherOrgId, oRoomB)].sort()),
    JSON.stringify(since(mark).map((r) => [r.method, r.body])));

  // The webhook guard: an allowed member is mirrored and left alone; an
  // outsider, or a deactivated account, holding a token is disconnected on arrival.
  mark = lk.reqs.length;
  const joinAs = (id, rid, orgId = DEFAULT_ORG_ID) => webhook({ event: 'participant_joined',
    room: { name: nm(orgId, rid) }, participant: { identity: String(id) } });
  await joinAs(member.id, room2);
  await joinAs(outsider.id, room2);
  await joinAs(solo.id, quietId);
  await until(() => rmFor(since(mark), solo.id).length >= 1 && rmFor(since(mark), String(outsider.id)).length >= 1);
  chk('a non-member arriving with a token is disconnected from that room',
    rmFor(since(mark), String(outsider.id)).some((r) => r.body.room === nm(DEFAULT_ORG_ID, room2) && r.sigOk),
    JSON.stringify(since(mark).map((r) => [r.method, r.body])));
  chk('a deactivated account arriving with a token is disconnected',
    rmFor(since(mark), solo.id).some((r) => r.body.room === nm(DEFAULT_ORG_ID, quietId)));
  chk('…and neither is mirrored into presence',
    !(await q.prepare('SELECT 1 FROM bridge_participants WHERE room_id IN (?, ?) AND user_id IN (?, ?)')
      .get(room2, quietId, outsider.id, solo.id)));
  chk('a member of the org is NOT disconnected, and is mirrored',
    rmFor(since(mark), member.id).length === 0
    && (await q.prepare('SELECT connected FROM bridge_participants WHERE room_id = ? AND user_id = ?').get(room2, member.id))?.connected === 1);

  // Suspending an organization hangs up its rooms — and only its rooms.
  if (hasConsole) {
    mark = lk.reqs.length;
    const susp = await call(R, 'PATCH', `/api/superadmin/orgs/${otherOrgId}`, { status: 'suspended' });
    chk('a platform operator suspends the other org', susp.status === 200, `got ${susp.status} ${JSON.stringify(susp.j)}`);
    await until(() => since(mark).some((r) => r.method === 'DeleteRoom' && r.body?.room === nm(otherOrgId, oRoomB)));
    chk('…DeleteRoom for its open room, nothing for anybody else\'s',
      since(mark).length === 1 && since(mark)[0].method === 'DeleteRoom' && since(mark)[0].body.room === nm(otherOrgId, oRoomB),
      JSON.stringify(since(mark).map((r) => [r.method, r.body])));
  } else {
    await q.prepare("UPDATE organizations SET status = 'suspended' WHERE id = ?").run(otherOrgId);
  }
  // A platform operator may act in any org, suspended included (requireSession's
  // rule); a member of the suspended org may not. Root first, guest as sentinel.
  mark = lk.reqs.length;
  await joinAs(root.id, oRoomB, otherOrgId);
  await joinAs(guest.id, oRoomB, otherOrgId);
  await until(() => rmFor(since(mark), guest.id).length >= 1);
  chk('a member of a SUSPENDED org arriving with a token is disconnected',
    rmFor(since(mark), guest.id).some((r) => r.body.room === nm(otherOrgId, oRoomB)));
  chk('a platform operator is not (they may act in any org)', rmFor(since(mark), root.id).length === 0,
    JSON.stringify(since(mark).map((r) => [r.method, r.body])));
  await q.prepare("UPDATE organizations SET status = 'active' WHERE id = ?").run(otherOrgId);

  // Deleting an organization: the names are read before the rows go.
  if (hasConsole) {
  const org3 = newId();
  await q.prepare(`INSERT INTO organizations (id, name, slug, plan, status, created_at)
    VALUES (?, 'Third Org', 'third', 'enterprise', 'active', ?)`).run(org3, now());
  const r3 = await mkBridge(org3, 'Third');
  mark = lk.reqs.length;
  const delOrg = await call(R, 'DELETE', `/api/superadmin/orgs/${org3}`);
  chk('a platform operator deletes an org with an open bridge', delOrg.status === 200, `got ${delOrg.status} ${JSON.stringify(delOrg.j)}`);
  chk('…DeleteRoom for that bridge, sent after the rows are gone',
    !!await until(() => since(mark).find((r) => r.method === 'DeleteRoom' && r.body?.room === nm(org3, r3))));
  } else {
    console.log('!! e2e-bridge: the platform console (routes/superadmin.js) is absent — the org suspend/delete -> DeleteRoom checks did NOT run (5 checks)');
  }

  // A sidecar that fails: the close still answers 200 and still closes the
  // row; the call is retried, then the failure is LOGGED — without the key.
  media._setBackoff([20, 20]);
  lk.status = 500;
  mark = lk.reqs.length;
  const errMark = errLines.length;
  const c500 = await call(L3, 'POST', `/api/room/${room2}/close`);
  chk('a LiveKit answering 500 does not fail the close', c500.status === 200 && c500.j?.ok === true,
    `got ${c500.status} ${JSON.stringify(c500.j)}`);
  chk('…the room is closed in the database regardless',
    (await q.prepare('SELECT status FROM bridges WHERE id = ?').get(room2))?.status === 'closed');
  const logged = await until(() => errLines.slice(errMark).find((l) => l.includes('DeleteRoom') && l.includes(nm(DEFAULT_ORG_ID, room2))));
  chk('…the failure is logged, naming the call, the room and the reason',
    !!logged && /HTTP 500/.test(logged), JSON.stringify(errLines.slice(errMark)));
  chk('…after retrying: three attempts in all', since(mark).filter((r) => r.body?.room === nm(DEFAULT_ORG_ID, room2)).length === 3,
    `${since(mark).length} attempts`);
  chk('…and the log line carries no secret and no token',
    !!logged && !logged.includes(LK_SECRET) && !/Bearer|eyJ/.test(logged), logged);
  // 404 is Twirp's not_found — the room is already gone, which is the state
  // asked for. Re-closing the (closed) room re-sends DeleteRoom by design.
  lk.status = 404;
  mark = lk.reqs.length;
  const err404 = errLines.length;
  await call(L3, 'POST', `/api/room/${room2}/close`);
  await until(() => since(mark).length >= 1);
  lk.status = 401;
  const err2 = errLines.length;
  mark = lk.reqs.length;
  const c401 = await call(L3, 'POST', `/api/room/${quietId}/close`);
  chk('a LiveKit refusing the credentials (401) does not fail the close either', c401.status === 200, `got ${c401.status}`);
  const logged401 = await until(() => errLines.slice(err2).find((l) => l.includes(nm(DEFAULT_ORG_ID, quietId))));
  chk('…is logged, and NOT retried — a wrong key does not get better',
    !!logged401 && /HTTP 401/.test(logged401) && since(mark).length === 1, `${since(mark).length} attempts: ${logged401}`);
  chk('a 404 (room already gone) is success: one attempt, nothing logged',
    lk.reqs.filter((r) => r.status === 404).length === 1
    && !errLines.slice(err404).some((l) => l.includes(nm(DEFAULT_ORG_ID, room2))), JSON.stringify(errLines.slice(err404)));
  lk.status = 200;
  media._setBackoff([1000, 5000, 30000]);

  // The API is the signal host over HTTP: a wss:// fallback must become https://.
  const savedInternal = config.livekit.internalUrl;
  config.livekit.internalUrl = 'wss://rt.e2e.test/';
  const derived = media._apiBase();
  config.livekit.internalUrl = 'ws://livekit:7880';
  const derivedPlain = media._apiBase();
  config.livekit.internalUrl = savedInternal;
  chk('the RoomService host is derived from a ws(s):// URL as http(s)://',
    derived === 'https://rt.e2e.test' && derivedPlain === 'http://livekit:7880', `${derived} ${derivedPlain}`);

  // ── summary ───────────────────────────────────────────────────────────────
  report();
}

main().catch(die);
