'use strict';
/*
 * Approvals with a second factor (lib/approvals.js has the protocol).
 *
 *   /v1/approvals         a pipeline asks and polls — API key, scope `approvals`
 *   /api/approvals        people look and answer — session or the app's OAuth token
 *   /api/approvals/keys   a phone registers the public half of its signing key
 *
 * An answer is only accepted with a signature by a key registered to the person
 * answering; the web app therefore SHOWS requests and votes but cannot answer.
 * That is the point: the second factor is the phone and the face in front of it.
 */
const express = require('express');
const { z } = require('zod');
const store = require('../db/shim');
const sec = require('../security');
const appr = require('../lib/approvals');
const appPush = require('../lib/app-push');
const contacts = require('../lib/contacts');
const { now, isStr, RateLimiter, httpError } = require('../util');
const { createRouteRegistrar, ApiProblem } = require('../lib/route-schema');

const v1 = express.Router();
const api = express.Router();
const routeV1 = createRouteRegistrar(v1, '/v1');
const routeApi = createRouteRegistrar(api, '/api/approvals');

const MAX_TITLE = 200;
const MAX_DESCRIPTION = 2000;
const DEFAULT_TTL_MIN = 60;
const MAX_TTL_MIN = 24 * 60;
const DEFAULT_ROLES = ['admin', 'cto', 'lead'];
// A request rings phones: a pipeline in a loop must not become a pager storm.
const perKey = new RateLimiter({ perMinute: 2, burst: 10 });

const ErrorResponse = z.object({ error: z.string() });

// ---- statements ----------------------------------------------------------------
const qMembers = store.prepare(`SELECT u.id, u.name, u.email, m.role FROM memberships m JOIN users u ON u.id = m.user_id
  WHERE m.org_id = ? AND u.active = 1`);
const qInsert = store.prepare(`INSERT INTO approval_requests
  (org_id, title, description, repo, ref, commit_sha, digest, required, approvers, status, created_by, created_at, expires_at)
  VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?)`);
const qRequest = store.prepare('SELECT * FROM approval_requests WHERE id = ? AND org_id = ?');
const qRequestLocked = store.prepare('SELECT * FROM approval_requests WHERE id = ? FOR UPDATE');
const qList = store.prepare(`SELECT * FROM approval_requests WHERE org_id = ? AND (? = 'all' OR status = 'pending')
  ORDER BY created_at DESC LIMIT 50`);
const qExpire = store.prepare(`UPDATE approval_requests SET status = 'expired', decided_at = expires_at
  WHERE org_id = ? AND status = 'pending' AND expires_at <= ?`);
const qVotes = store.prepare(`SELECT v.*, u.name AS user_name, k.label AS key_label FROM approval_votes v
  JOIN users u ON u.id = v.user_id JOIN approval_signing_keys k ON k.id = v.key_id
  WHERE v.request_id = ? ORDER BY v.created_at`);
const qInsVote = store.prepare(`INSERT INTO approval_votes (request_id, user_id, key_id, decision, signed_at, signature, created_at)
  VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT (request_id, user_id) DO NOTHING`);
const qDecide = store.prepare(`UPDATE approval_requests SET status = ?, decided_at = ? WHERE id = ? AND status = 'pending'`);
const qCancel = store.prepare(`UPDATE approval_requests SET status = 'canceled', decided_at = ? WHERE id = ? AND org_id = ? AND status = 'pending'`);
const qKey = store.prepare('SELECT * FROM approval_signing_keys WHERE id = ? AND user_id = ? AND revoked_at IS NULL');
const qKeyTouch = store.prepare('UPDATE approval_signing_keys SET last_used_at = ? WHERE id = ?');
const qInsKey = store.prepare(`INSERT INTO approval_signing_keys (user_id, public_key, label, created_at)
  VALUES (?, ?, ?, ?) ON CONFLICT (public_key) DO NOTHING`);
const qMyKeys = store.prepare(`SELECT id, label, created_at, last_used_at FROM approval_signing_keys
  WHERE user_id = ? AND revoked_at IS NULL ORDER BY created_at DESC`);
const qRevoke = store.prepare('UPDATE approval_signing_keys SET revoked_at = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL');
const qAppMethods = store.prepare("SELECT * FROM contact_methods WHERE user_id = ? AND kind = 'app'");

const idParam = (v) => (/^[1-9]\d{0,15}$/.test(String(v)) ? String(v) : null);
const approversOf = (r) => { try { return JSON.parse(r.approvers); } catch { return []; } };

/** A request read through here is never stale: one past its deadline says so. */
async function load(id, orgId) {
  await qExpire.run(orgId, now());
  return qRequest.get(id, orgId);
}

function summary(r, votes, userId = null) {
  const approvers = approversOf(r);
  return {
    id: Number(r.id), orgId: String(r.org_id), title: r.title, description: r.description, repo: r.repo, ref: r.ref, commit: r.commit_sha,
    digest: r.digest, required: Number(r.required), approverCount: approvers.length, status: r.status,
    approvals: votes.filter((v) => v.decision === 'approve').length,
    denials: votes.filter((v) => v.decision === 'deny').length,
    createdAt: Number(r.created_at), expiresAt: Number(r.expires_at), decidedAt: r.decided_at == null ? null : Number(r.decided_at),
    ...(userId ? {
      canAnswer: r.status === 'pending' && approvers.includes(String(userId)) && !votes.some((v) => String(v.user_id) === String(userId)),
      myAnswer: (votes.find((v) => String(v.user_id) === String(userId)) || {}).decision || null,
    } : {}),
  };
}

/** Tell the people who may answer. A notification nobody can act on would be noise. */
async function notify(r, approverIds) {
  for (const uid of approverIds) {
    for (const m of await qAppMethods.all(uid)) {
      let device = null;
      try { device = JSON.parse(contacts.decodeAddress(m) || 'null'); } catch { /* unreadable row */ }
      if (!appPush.isDevice(device)) continue;
      appPush.send(device, {
        title: `Freigabe: ${r.title}`.slice(0, 200),
        body: `${r.repo}${r.ref ? ` · ${r.ref}` : ''} · ${r.commit_sha.slice(0, 12)}`,
        orgId: r.org_id, approvalId: Number(r.id),
      }, m.id).catch((e) => console.error('approval notification failed:', e.message));
    }
  }
}

// ---- the pipeline ---------------------------------------------------------------
const CreateBody = z.object({
  title: z.unknown().meta({ description: 'What is being approved, as people will read it ("Deploy api to production").' }),
  description: z.unknown().optional(),
  repo: z.unknown().meta({ description: 'Repository, e.g. "acme/api".' }),
  ref: z.unknown().optional().meta({ description: 'Branch or tag.' }),
  commit: z.unknown().meta({ description: 'The full commit SHA (40 or 64 hex). The approval is for this commit and nothing else.' }),
  required: z.unknown().optional().meta({ description: 'How many must approve (x of y). Default 1.' }),
  approvers: z.unknown().optional().meta({ description: 'E-mail addresses of members who may answer. Default: every active admin, cto and lead.' }),
  ttlMinutes: z.unknown().optional().meta({ description: 'How long the request stays open. Default 60, at most 1440.' }),
});
const V1Status = z.object({
  id: z.number(), status: z.enum(['pending', 'approved', 'denied', 'expired', 'canceled']),
  required: z.number(), approverCount: z.number(), approvals: z.number(), denials: z.number(),
  digest: z.string(), expiresAt: z.number(), decidedAt: z.number().nullable(),
});

routeV1({
  method: 'post', path: '/approvals',
  summary: 'Ask for an approval of one exact commit (x of y, answered with a second factor)',
  description: 'API key scope `approvals`. The named people are notified in the OpsCat app and answer with Face ID; '
    + 'one denial ends the request as `denied`. Poll `GET /v1/approvals/:id` until `status` is no longer `pending`.',
  tags: ['Approvals'], auth: 'apiKey',
  middleware: [sec.requireApiKey('approvals')],
  body: CreateBody, successStatus: 201,
  responses: { 201: V1Status, 400: ErrorResponse, 429: ErrorResponse },
}, async ({ req }) => {
  if (!perKey.allow(`a${req.apiKey.id}`)) throw new ApiProblem(429, 'too many approval requests from this key');
  const b = req.body || {};
  if (!isStr(b.title, MAX_TITLE) || !b.title.trim()) throw new ApiProblem(400, 'title required');
  if (!isStr(b.repo, 200) || !/^[\w.-]+(\/[\w.-]+)*$/.test(b.repo)) throw new ApiProblem(400, 'repo required (e.g. "acme/api")');
  if (b.ref != null && (!isStr(b.ref, 200) || /[\s\u0000-\u001f]/.test(b.ref))) throw new ApiProblem(400, 'bad ref');
  const commit = typeof b.commit === 'string' ? b.commit.toLowerCase() : b.commit;
  if (!appr.isSha(commit)) throw new ApiProblem(400, 'commit must be the full SHA (40 or 64 hex characters)');
  if (b.description != null && !isStr(b.description, MAX_DESCRIPTION)) throw new ApiProblem(400, 'description too long');

  const members = await qMembers.all(req.orgId);
  let approvers;
  if (b.approvers != null) {
    if (!Array.isArray(b.approvers) || !b.approvers.length || b.approvers.length > 50) throw new ApiProblem(400, 'approvers must be a list of e-mail addresses');
    const byMail = new Map(members.map((m) => [String(m.email).toLowerCase(), m]));
    approvers = [];
    for (const e of b.approvers) {
      const m = typeof e === 'string' ? byMail.get(e.trim().toLowerCase()) : null;
      // Not "unknown user": the answer must not tell a key holder who has an account here.
      if (!m) throw new ApiProblem(400, 'every approver must be an active member of this organization');
      if (!approvers.includes(String(m.id))) approvers.push(String(m.id));
    }
  } else {
    approvers = members.filter((m) => DEFAULT_ROLES.includes(m.role)).map((m) => String(m.id));
  }
  if (!approvers.length) throw new ApiProblem(400, 'nobody may approve: name approvers, or give somebody the admin, cto or lead role');
  const required = b.required == null ? 1 : b.required;
  if (!Number.isInteger(required) || required < 1 || required > approvers.length) {
    throw new ApiProblem(400, `required must be between 1 and ${approvers.length} (the number of approvers)`);
  }
  const ttl = b.ttlMinutes == null ? DEFAULT_TTL_MIN : b.ttlMinutes;
  if (!Number.isInteger(ttl) || ttl < 5 || ttl > MAX_TTL_MIN) throw new ApiProblem(400, `ttlMinutes must be between 5 and ${MAX_TTL_MIN}`);

  const t = now();
  const title = b.title.trim();
  const ref = b.ref ? b.ref.trim() : null;
  const digest = appr.digestOf({ orgId: req.orgId, repo: b.repo, ref, commit, title, required, createdAt: t });
  const id = Number(await qInsert.insert(req.orgId, title, b.description ? b.description.trim() : null, b.repo, ref, commit,
    digest, required, JSON.stringify(approvers), `key:${req.apiKey.id}`, t, t + ttl * 60000));
  sec.audit(null, 'approval_request', `#${id} ${b.repo}@${commit.slice(0, 12)} ${required}/${approvers.length} by key ${req.apiKey.name}`, req.orgId);
  const r = await qRequest.get(id, req.orgId);
  notify(r, approvers).catch((e) => console.error('approval notify failed:', e.message));
  const { canAnswer: _c, myAnswer: _m, ...s } = summary(r, []);
  return { id: s.id, status: s.status, required: s.required, approverCount: s.approverCount, approvals: 0, denials: 0, digest, expiresAt: s.expiresAt, decidedAt: null };
});

routeV1({
  method: 'get', path: '/approvals/:id',
  summary: 'Where an approval request stands (for the pipeline polling it)',
  tags: ['Approvals'], auth: 'apiKey',
  middleware: [sec.requireApiKey('approvals')],
  params: z.object({ id: z.string() }),
  responses: { 200: V1Status, 404: ErrorResponse },
}, async ({ req }) => {
  const id = idParam(req.params.id);
  const r = id && await load(id, req.orgId);
  if (!r) throw new ApiProblem(404, 'approval request not found');
  const s = summary(r, await qVotes.all(r.id));
  return { id: s.id, status: s.status, required: s.required, approverCount: s.approverCount, approvals: s.approvals, denials: s.denials, digest: s.digest, expiresAt: s.expiresAt, decidedAt: s.decidedAt };
});

routeV1({
  method: 'post', path: '/approvals/:id/cancel',
  summary: 'Withdraw a pending approval request',
  tags: ['Approvals'], auth: 'apiKey',
  middleware: [sec.requireApiKey('approvals')],
  params: z.object({ id: z.string() }),
  responses: { 200: z.object({ ok: z.literal(true) }), 404: ErrorResponse, 409: ErrorResponse },
}, async ({ req }) => {
  const id = idParam(req.params.id);
  const r = id && await load(id, req.orgId);
  if (!r) throw new ApiProblem(404, 'approval request not found');
  const w = await qCancel.run(now(), r.id, req.orgId);
  if (w.changes !== 1) throw new ApiProblem(409, `approval request is ${r.status}`);
  sec.audit(null, 'approval_cancel', `#${r.id} by key ${req.apiKey.name}`, req.orgId);
  return { ok: true };
});

// ---- people ---------------------------------------------------------------------
// Read by a person in the browser or the app. Answering — and registering the key
// an answer is signed with — only from a client the person allowed to sign: an
// OAuth grant with the `approve` scope (the OpsCat app asks for it, the consent
// screen spells it out). A browser session cannot: whoever may register a key may
// answer in that person's name, so a web session that could would turn the
// second factor into the first one. An API key is not a person and gets nothing.
api.use(sec.requireSessionOrToken);
api.use((req, res, next) => (req.authKind === 'apikey' ? httpError(res, 403, 'approvals are answered by people, not by API keys') : next()));
const requireSigner = (req, res, next) => {
  const scopes = req.authKind === 'oauth' ? String(req.oauthToken.scopes || '').split(',') : [];
  if (!scopes.includes('approve')) return httpError(res, 403, 'only the OpsCat app may sign approvals — sign in to it again and allow "approve"');
  return next();
};

const Summary = z.object({
  id: z.number(), orgId: z.string(), title: z.string(), description: z.string().nullable(), repo: z.string(), ref: z.string().nullable(),
  commit: z.string(), digest: z.string(), required: z.number(), approverCount: z.number(), status: z.string(),
  approvals: z.number(), denials: z.number(), createdAt: z.number(), expiresAt: z.number(), decidedAt: z.number().nullable(),
  canAnswer: z.boolean().optional(), myAnswer: z.string().nullable().optional(),
});
const Detail = Summary.extend({
  approvers: z.array(z.object({ id: z.string(), name: z.string() })),
  votes: z.array(z.object({ userId: z.string(), user: z.string(), decision: z.string(), at: z.number(), device: z.string() })),
});

routeApi({
  method: 'get', path: '/keys',
  summary: "This person's signing keys (one per phone)",
  tags: ['Approvals'], auth: 'session',
  responses: { 200: z.object({ keys: z.array(z.object({ id: z.number(), label: z.string(), createdAt: z.number(), lastUsedAt: z.number().nullable() })) }) },
}, async ({ req }) => ({
  keys: (await qMyKeys.all(req.user.id)).map((k) => ({ id: Number(k.id), label: k.label, createdAt: Number(k.created_at), lastUsedAt: k.last_used_at == null ? null : Number(k.last_used_at) })),
}));

routeApi({
  method: 'post', path: '/keys', middleware: [requireSigner],
  summary: 'Register the public half of a phone signing key',
  description: 'The private half is created on the phone, stored behind Face ID and never sent. A key belongs to the '
    + 'person who registered it and signs only their answers.',
  tags: ['Approvals'], auth: 'session',
  body: z.object({ publicKey: z.unknown().meta({ description: 'Ed25519, 32 bytes, base64url.' }), label: z.unknown().optional() }),
  successStatus: 201,
  responses: { 201: z.object({ id: z.number() }), 400: ErrorResponse, 409: ErrorResponse },
}, async ({ req }) => {
  const b = req.body || {};
  if (!appr.isPublicKey(b.publicKey)) throw new ApiProblem(400, 'publicKey must be 32 bytes of Ed25519, base64url');
  // eslint-disable-next-line no-control-regex
  const label = isStr(b.label, 60) && b.label.trim() ? b.label.replace(/[\u0000-\u001f\u007f]/g, '').trim() : 'Phone';
  const id = await qInsKey.insert(req.user.id, b.publicKey, label, now());
  if (!id) throw new ApiProblem(409, 'this key is already registered');
  sec.audit(req.user.id, 'approval_key_add', label, req.orgId);
  return { id: Number(id) };
});

routeApi({
  method: 'delete', path: '/keys/:id',
  summary: 'Revoke a signing key (a lost phone)',
  tags: ['Approvals'], auth: 'session',
  params: z.object({ id: z.string() }),
  responses: { 200: z.object({ ok: z.literal(true) }), 404: ErrorResponse },
}, async ({ req }) => {
  const id = idParam(req.params.id);
  const w = id ? await qRevoke.run(now(), id, req.user.id) : { changes: 0 };
  if (w.changes !== 1) throw new ApiProblem(404, 'key not found');
  sec.audit(req.user.id, 'approval_key_revoke', `#${id}`, req.orgId);
  return { ok: true };
});

routeApi({
  method: 'get', path: '/',
  summary: 'Approval requests of this organization (pending, or all of the last 50)',
  tags: ['Approvals'], auth: 'session',
  query: z.object({ status: z.enum(['pending', 'all']).optional() }),
  responses: { 200: z.object({ requests: z.array(Summary) }) },
}, async ({ req }) => {
  await qExpire.run(req.orgId, now());
  const rows = await qList.all(req.orgId, req.query.status === 'all' ? 'all' : 'pending');
  const out = [];
  for (const r of rows) out.push(summary(r, await qVotes.all(r.id), req.user.id));
  return { requests: out };
});

async function detail(r, userId) {
  const votes = await qVotes.all(r.id);
  const members = new Map((await qMembers.all(r.org_id)).map((m) => [String(m.id), m]));
  return {
    ...summary(r, votes, userId),
    approvers: approversOf(r).map((id) => ({ id, name: (members.get(id) || {}).name || 'former member' })),
    votes: votes.map((v) => ({ userId: String(v.user_id), user: v.user_name, decision: v.decision, at: Number(v.created_at), device: v.key_label })),
  };
}

routeApi({
  method: 'get', path: '/:id',
  summary: 'One approval request with who may answer and who did',
  tags: ['Approvals'], auth: 'session',
  params: z.object({ id: z.string() }),
  responses: { 200: Detail, 404: ErrorResponse },
}, async ({ req }) => {
  const id = idParam(req.params.id);
  const r = id && await load(id, req.orgId);
  if (!r) throw new ApiProblem(404, 'approval request not found');
  return detail(r, req.user.id);
});

routeApi({
  method: 'post', path: '/:id/answer', middleware: [requireSigner],
  summary: 'Approve or deny — signed on the phone',
  description: 'The signature is Ed25519 over the message in lib/approvals.js, by a key this person registered. '
    + 'Refused (400) for a wrong or foreign key, a bad signature, or a `signedAt` more than five minutes off; '
    + '403 for somebody who is not an approver; 409 once this person answered or the request is decided.',
  tags: ['Approvals'], auth: 'session',
  params: z.object({ id: z.string() }),
  body: z.object({ decision: z.unknown(), keyId: z.unknown(), signedAt: z.unknown(), signature: z.unknown() }),
  responses: { 200: Detail, 400: ErrorResponse, 403: ErrorResponse, 404: ErrorResponse, 409: ErrorResponse },
}, async ({ req }) => {
  const id = idParam(req.params.id);
  const r = id && await load(id, req.orgId);
  if (!r) throw new ApiProblem(404, 'approval request not found');
  if (r.status !== 'pending') throw new ApiProblem(409, `approval request is ${r.status}`);
  if (!approversOf(r).includes(String(req.user.id))) throw new ApiProblem(403, 'you are not an approver of this request');
  const b = req.body || {};
  if (!appr.DECISIONS.includes(b.decision)) throw new ApiProblem(400, "decision must be 'approve' or 'deny'");
  const keyId = idParam(b.keyId);
  const key = keyId && await qKey.get(keyId, req.user.id);
  if (!key) throw new ApiProblem(400, 'unknown signing key');
  const t = now();
  if (!Number.isInteger(b.signedAt) || Math.abs(t - b.signedAt) > appr.CLOCK_SKEW_MS) throw new ApiProblem(400, "signedAt is too far from the server's clock");
  const message = appr.messageFor({ requestId: r.id, digest: r.digest, decision: b.decision, signedAt: b.signedAt });
  if (!appr.verify(key.public_key, message, b.signature)) throw new ApiProblem(400, 'signature does not verify');

  // The vote and its consequence in one transaction, with the request row
  // locked: two last approvals arriving together must not both see "one short".
  const outcome = await store.withTx(async () => {
    const locked = await qRequestLocked.get(r.id);
    if (!locked || locked.status !== 'pending') return { conflict: `approval request is ${locked ? locked.status : 'gone'}` };
    const w = await qInsVote.run(r.id, req.user.id, key.id, b.decision, b.signedAt, b.signature, t);
    if (w.changes !== 1) return { conflict: 'you have already answered this request' };
    const next = appr.decide({ required: Number(locked.required), approvers: approversOf(locked), votes: await qVotes.all(r.id) });
    if (next !== 'pending') await qDecide.run(next, t, r.id);
    return { next };
  });
  if (outcome.conflict) throw new ApiProblem(409, outcome.conflict);
  await qKeyTouch.run(t, key.id);
  sec.audit(req.user.id, b.decision === 'approve' ? 'approval_approve' : 'approval_deny', `#${r.id} ${r.repo}@${r.commit_sha.slice(0, 12)} with key "${key.label}"`, req.orgId);
  return detail(await qRequest.get(r.id, req.orgId), req.user.id);
});

module.exports = { v1, api };
