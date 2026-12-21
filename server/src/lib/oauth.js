'use strict';
// OAuth 2.1 authorization server for the MCP endpoint.
//
// Shape (all mandated or strongly recommended by MCP revision 2025-11-25):
//   • public clients only — no client_secret, PKCE S256 mandatory (`plain` rejected)
//   • dynamic client registration, RFC 7591
//   • authorization codes: single-use, 10 min, stored hashed
//   • access tokens 1 h, refresh tokens 30 d with rotation
//   • RFC 8707 audience binding — a token carries the resource it may drive
//
// A token binds (user, org, scopes). It deliberately does NOT carry a role:
// the role is read from `memberships` on every request, so a role change or a
// revoked membership takes effect at once rather than living on in the token.

const crypto = require('crypto');
const q = require('../db/shim');
const { now, sha256, randHex } = require('../util');
const tokens = require('./tokens');
const { listMemberships } = require('../db');

const CODE_TTL_MS = 10 * 60 * 1000;
const ACCESS_TTL_MS = 60 * 60 * 1000;
const REFRESH_TTL_MS = 30 * 24 * 60 * 60 * 1000;

// The scopes a client may ask for. `read` is everything the UI can display;
// `write` covers the mutating tools. Deliberately coarse — OpsCat has one tool
// family, so per-family scopes would be noise (see docs/MCP-PLAN.md).
//
// `approve` is the exception, and it is not about a tool family: it lets a
// client register a signing key and answer an approval with it
// (routes/approvals.js). Whoever may register a key may answer in that
// person's name, so it is granted only when a client ASKS for it (the OpsCat
// app does), it is spelled out on the consent screen, a client registered
// without naming scopes does not get it, and the discovery document does not
// advertise it — a generic MCP client that requests "everything supported"
// must not end up holding it.
const AVAILABLE_SCOPES = ['read', 'write', 'approve'];
const DEFAULT_SCOPES = ['read', 'write'];

// How a grant names the organizations it covers. 'list' is the default and the
// only one the consent screen picks unless the person asks for the other.
const ORG_SCOPES = ['list', 'all'];

// The stored set, normalised. It is an UPPER BOUND and never an authority —
// every caller intersects it with `memberships`, which is what makes leaving an
// organization take effect on the next request rather than at token expiry.
//
// A row written before multi-org existed has org_scope 'list' and org_ids NULL,
// and answers [org_id]: the exact behaviour it had, with no branch anywhere that
// has to know it is a legacy row.
function grantOrgs(row) {
  if (row.org_scope === 'all') return { scope: 'all', ids: null };
  const ids = String(row.org_ids || '').split(',').map((x) => x.trim()).filter(Boolean);
  return { scope: 'list', ids: ids.length ? ids : [row.org_id] };
}

// The organizations a grant can actually act in, right now.
//
// This is THE function multi-org rests on, and the reason it is one function:
// the stored set is an upper bound and `memberships` is the authority, so the
// answer is an intersection that has to be recomputed per request. A snapshot
// held anywhere — in the token, in a session, in a principal built at connect
// time — would keep answering "yes" for an organization somebody was removed
// from, for as long as that snapshot lived.
//
// Returns membership rows ({ org_id, role, name, slug, plan, status }), so the
// role comes from the same place `requireRole` reads it and differs per org,
// which it genuinely can: admin in one, analyst in another.
async function resolveOrgs(userId, row) {
  const g = grantOrgs(row);
  const mine = await listMemberships(userId);
  return g.scope === 'all' ? mine : mine.filter((m) => g.ids.includes(m.org_id));
}

// Written form of the same thing, for the two INSERTs. `all` deliberately
// stores NO list: a snapshot taken at consent time would be a second answer to
// "which orgs?" that silently disagrees with the first one a month later.
function orgColumns(orgScope, orgIds) {
  return orgScope === 'all'
    ? ['all', null]
    : ['list', (Array.isArray(orgIds) ? orgIds : []).filter(Boolean).join(',') || null];
}

const insClient = q.prepare(
  'INSERT INTO oauth_clients (client_id, name, redirect_uris, scopes, created_at) VALUES (?,?,?,?,?)');
const getClientStmt = q.prepare('SELECT * FROM oauth_clients WHERE client_id = ?');

const insCode = q.prepare(`INSERT INTO oauth_codes
  (code_hash, client_id, user_id, org_id, redirect_uri, code_challenge, scopes, org_scope, org_ids,
   resource, expires_at, created_at)
  VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`);
const getCode = q.prepare('SELECT * FROM oauth_codes WHERE code_hash = ?');
const delCode = q.prepare('DELETE FROM oauth_codes WHERE code_hash = ?');

const insToken = q.prepare(`INSERT INTO oauth_tokens
  (token_hash, kind, client_id, user_id, org_id, scopes, org_scope, org_ids, resource,
   expires_at, created_at, grant_id, parent_hash)
  VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`);
const getToken = q.prepare("SELECT * FROM oauth_tokens WHERE token_hash = ? AND kind = ?");
// FOR UPDATE: every presentation of one refresh token is serialised on its row,
// so "rotated?" and "what did its rotation issue?" are read AFTER the previous
// presentation committed its successor — never in the gap between the two.
const lockRefresh = q.prepare(
  "SELECT * FROM oauth_tokens WHERE token_hash = ? AND kind = 'refresh' FOR UPDATE");
const markRotated = q.prepare(
  'UPDATE oauth_tokens SET rotated_at = ? WHERE id = ? AND rotated_at IS NULL AND revoked_at IS NULL');
// "Was the successor used?" — either half of the pair counts. The refresh half
// is used once it has itself been rotated; the access half once it has
// authenticated a single request (verifyAccessToken stamps last_used_at). A
// superseded successor never counts: it is superseded only while unused, its
// refresh half then carries `revoked_at` and never `rotated_at`, and its
// access half is deleted.
const successorUsed = q.prepare(`SELECT COUNT(*) AS n FROM oauth_tokens
  WHERE client_id = ? AND parent_hash = ?
    AND ((kind = 'refresh' AND rotated_at IS NOT NULL) OR (kind = 'access' AND last_used_at IS NOT NULL))`);
const supersedeRefresh = q.prepare(`UPDATE oauth_tokens SET revoked_at = ?
  WHERE client_id = ? AND parent_hash = ? AND kind = 'refresh' AND revoked_at IS NULL`);
const delAccessChildren = q.prepare(
  "DELETE FROM oauth_tokens WHERE client_id = ? AND parent_hash = ? AND kind = 'access'");
const delFamily = q.prepare('DELETE FROM oauth_tokens WHERE client_id = ? AND grant_id = ?');
const touchClientAuthorized = q.prepare(`UPDATE oauth_clients
  SET authorized_at = COALESCE(authorized_at, ?), last_active_at = ? WHERE client_id = ?`);
const touchClientActive = q.prepare('UPDATE oauth_clients SET last_active_at = ? WHERE client_id = ?');
const delToken = q.prepare('DELETE FROM oauth_tokens WHERE token_hash = ?');
const touchToken = q.prepare('UPDATE oauth_tokens SET last_used_at = ? WHERE id = ?');
const delTokensForClientUser = q.prepare(
  'DELETE FROM oauth_tokens WHERE client_id = ? AND user_id = ? AND org_id = ?');
const listTokensForUser = q.prepare(`SELECT client_id, org_id, scopes, org_scope, org_ids,
  MAX(created_at) created_at, MAX(last_used_at) last_used_at, COUNT(*) n
  FROM oauth_tokens WHERE user_id = ? AND kind = 'access' AND expires_at > ?
  GROUP BY client_id, org_id, scopes, org_scope, org_ids`);

// ── clients ────────────────────────────────────────────────────────────────

// RFC 7591 §2: a redirect URI must be absolute and carry no fragment. We accept
// https, http on loopback only (the desktop-client convention), and custom
// schemes (cursor://, vscode://) which native clients register.
/* Registration is open (RFC 7591 — an MCP client registers itself), so a
 * redirect URI is a string a stranger chose, and the consent screen ends by
 * sending the user's browser to it. A native app's own scheme (`opscat://auth`,
 * `cursor://…`) is what that is for; a scheme the BROWSER executes or renders
 * itself is not a redirect target at all — `javascript:` runs in our origin
 * the moment it is navigated to from our page. */
const BROWSER_SCHEMES = new Set(['javascript:', 'data:', 'vbscript:', 'file:', 'blob:', 'about:',
  'view-source:', 'filesystem:', 'ftp:', 'ws:', 'wss:', 'mailto:', 'tel:', 'sms:', 'chrome:', 'resource:', 'jar:']);
const MAX_REDIRECT_URIS = 10;
const MAX_REDIRECT_URI_LEN = 500;

function validRedirectUri(uri) {
  if (typeof uri !== 'string' || uri.length > MAX_REDIRECT_URI_LEN) return false;
  let u;
  try { u = new URL(uri); } catch { return false; }
  if (u.hash) return false;
  if (u.protocol === 'https:') return true;
  if (u.protocol === 'http:') return ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname);
  if (BROWSER_SCHEMES.has(u.protocol)) return false;
  return /^[a-z][a-z0-9+.-]*:$/.test(u.protocol); // a native app's own scheme
}

async function registerClient({ name, redirectUris, scopes }) {
  const uris = Array.isArray(redirectUris) ? redirectUris.filter((u) => typeof u === 'string') : [];
  if (!uris.length) throw new Error('redirect_uris required');
  if (uris.length > MAX_REDIRECT_URIS) throw new Error(`at most ${MAX_REDIRECT_URIS} redirect_uris`);
  for (const u of uris) if (!validRedirectUri(u)) throw new Error(`invalid redirect_uri: ${String(u).slice(0, 80)}`);
  const granted = (Array.isArray(scopes) ? scopes : String(scopes || '').split(/\s+/))
    .filter((s) => AVAILABLE_SCOPES.includes(s));
  const clientId = tokens.mint('mcpClient', 16);
  await insClient.run(clientId, String(name || 'MCP client').slice(0, 120), JSON.stringify(uris),
    (granted.length ? granted : DEFAULT_SCOPES).join(','), now());
  return getClient(clientId);
}

async function getClient(clientId) {
  const row = await getClientStmt.get(String(clientId || ''));
  if (!row) return null;
  return { ...row, redirect_uris: JSON.parse(row.redirect_uris), scopes: row.scopes.split(',') };
}

// ── authorization codes ────────────────────────────────────────────────────

async function issueCode({ clientId, userId, orgId, orgScope, orgIds, redirectUri,
  codeChallenge, scopes, resource }) {
  const code = randHex(32);
  const t = now();
  const [scope, ids] = orgColumns(orgScope, orgIds);
  await insCode.run(sha256(code), clientId, userId, orgId, redirectUri, codeChallenge,
    scopes.join(','), scope, ids, resource || null, t + CODE_TTL_MS, t);
  return code;
}

// Single-use: the row is deleted whether or not verification succeeds, so a
// leaked code cannot be retried against a different verifier.
async function consumeCode(code, { clientId, redirectUri, codeVerifier }) {
  const hash = sha256(String(code || ''));
  const row = await getCode.get(hash);
  if (!row) return { error: 'invalid_grant' };
  // The DELETE is the gate, not the SELECT above. With an await between the two,
  // two redemptions of one code both read the row and both reach the token issue
  // below — one authorization mints two independently-revocable token pairs.
  //
  // Be precise about what that costs, because the obvious claim is wrong: this
  // does NOT defeat PKCE. The S256 comparison further down is a pure function of
  // the verifier the caller presents, so an attacker who intercepted the code
  // and does not have the verifier gains nothing by racing. What is lost is the
  // single-use guarantee RFC 6749 §4.1.2 requires — and with it the only signal
  // that a code was used twice. If the code AND the verifier both leak (a
  // malicious app on the same device, a proxy, a log line), the legitimate
  // exchange today fails with `invalid_grant` and surfaces the theft; under the
  // race both succeed and nothing anywhere reports it.
  //
  // Exactly one caller gets `changes === 1`; the other is told invalid_grant,
  // the same answer a stale code already gets.
  if ((await delCode.run(hash)).changes !== 1) return { error: 'invalid_grant' };
  if (row.expires_at < now()) return { error: 'invalid_grant' };
  if (row.client_id !== clientId) return { error: 'invalid_grant' };
  if (row.redirect_uri !== redirectUri) return { error: 'invalid_grant' };
  // PKCE S256 — the only method we accept (see the metadata document).
  const challenge = crypto.createHash('sha256').update(String(codeVerifier || '')).digest('base64url');
  if (challenge !== row.code_challenge) return { error: 'invalid_grant' };
  return { row };
}

// ── tokens ─────────────────────────────────────────────────────────────────

// A GRANT is one completed authorization and every pair rotated out of it. Each
// token row carries its `grant_id` (minted at the code exchange, inherited on
// every rotation) and its `parent_hash` (the refresh token it was rotated from;
// NULL for the pair the code exchange issued). Reuse detection revokes exactly
// one grant: the same person's other connections — another client, or the same
// client authorized again on a second device — are a different grant and are
// not touched.
/**
 * @param {{ clientId: string, userId: string, orgId: string, orgScope: string, orgIds: any,
 *   scopes: any, resource: any, grantId?: string, parentHash?: string, at?: number }} p
 */
async function issueTokens({ clientId, userId, orgId, orgScope, orgIds, scopes, resource,
  grantId, parentHash, at }) {
  const access = tokens.mint('mcpAccess', 32);
  const refresh = tokens.mint('mcpRefresh', 32);
  const t = at || now();
  const g = grantId || randHex(16);
  const s = Array.isArray(scopes) ? scopes.join(',') : String(scopes);
  // Carried through the rotation exactly like `scopes`: a refresh must not be a
  // way to widen or narrow what was consented to.
  const [oScope, oIds] = orgColumns(orgScope, orgIds);
  await insToken.run(sha256(access), 'access', clientId, userId, orgId, s, oScope, oIds,
    resource || null, t + ACCESS_TTL_MS, t, g, parentHash || null);
  await insToken.run(sha256(refresh), 'refresh', clientId, userId, orgId, s, oScope, oIds,
    resource || null, t + REFRESH_TTL_MS, t, g, parentHash || null);
  // What the DCR sweep reads (sweepClients): a client that has completed an
  // authorization, and when it last had a token issued. Stamped on ISSUE only,
  // not on every request an access token authenticates — that would be a second
  // write per MCP call, for a number the sweep compares against 90 days and an
  // access token outlives its issue by one hour at most.
  if (parentHash) await touchClientActive.run(t, clientId);
  else await touchClientAuthorized.run(t, t, clientId);
  return {
    access_token: access,
    refresh_token: refresh,
    token_type: 'Bearer',
    expires_in: Math.floor(ACCESS_TTL_MS / 1000),
    scope: s.split(',').join(' '),
  };
}

/*
 * How long a rotated refresh token may be presented AGAIN without that being
 * reuse — and only while nothing it rotated into has been used.
 *
 * OAuth 2.1 / RFC 9700 §4.14.2: a refresh token that was already rotated and is
 * presented again means two parties hold it, and the server cannot tell which
 * one is legitimate — so it revokes the whole grant, and both have to come back
 * through consent. That is the rule below, with one carve-out.
 *
 * The carve-out is for a LOST RESPONSE, and it exists because of the phone app:
 * it refreshes single-flight on a cellular network, the server rotates and
 * commits, the answer dies in a tunnel, and the app — which never saw the new
 * pair — retries with the token it still has. Without the carve-out that retry
 * is indistinguishable from theft and ends the session, and the app signs a
 * person out of an on-call tool for walking into a lift. So: presented again
 * within GRACE_MS of its rotation, and NEITHER half of the pair it rotated into
 * has been used, it rotates again from the same token and the unused successor
 * is invalidated (refresh tombstoned, access deleted).
 *
 * Why this keeps the property rotation exists for: there is still exactly one
 * live branch. If the retry was an attacker racing the real client, the real
 * client's successor is the one invalidated — and the moment it presents it,
 * that is a superseded token presented, i.e. reuse, and the grant is revoked
 * and audited. What the window costs is bounded: it never moves (measured from
 * the FIRST rotation), and it closes early the moment the client uses its new
 * access token — which a client that refreshed because it needed one does at
 * once.
 *
 * "Used" deliberately includes the ACCESS half, which is stricter than "the
 * successor refresh token was never used": a client that has authenticated with
 * the new access token demonstrably received the response, so no lost-response
 * story covers a replay after that.
 */
const GRACE_MS = 60 * 1000;

/*
 * Rotation: the presented refresh token is consumed and a fresh pair issued, in
 * ONE transaction holding the presented row — so a concurrent presentation waits
 * and then sees the committed successor rather than the gap before it.
 *
 * A consumed token is NOT deleted. It stays as a tombstone (`rotated_at`) until
 * its own `expires_at`, which is what lets a later presentation be recognised as
 * reuse instead of answering "unknown token" and letting the thief's branch live.
 *
 * `stillAllowed(row)` is the caller's membership test, run inside the
 * transaction after the token checks; false revokes the (client, user, org)
 * grant exactly as before.
 *
 * Returns { tokens, row } on success, { error, reuse?, revoked?, row? } otherwise.
 */
/**
 * @param {any} token
 * @param {string} clientId
 * @param {{ stillAllowed?: (row: any) => Promise<boolean>, at?: number }} [opts]
 */
async function rotateRefresh(token, clientId, { stillAllowed, at } = {}) {
  const t = at || now();
  const hash = sha256(String(token || ''));
  return q.withTx(async () => {
    const row = await lockRefresh.get(hash);
    if (!row) return { error: 'invalid_grant' };
    if (row.expires_at < t || row.client_id !== clientId) return { error: 'invalid_grant' };

    let reuse = row.revoked_at != null;   // a superseded successor, presented
    if (!reuse && row.rotated_at != null) {
      const used = (await successorUsed.get(clientId, hash)).n > 0;
      if (used || t - row.rotated_at > GRACE_MS) reuse = true;
      else {
        // Lost response: invalidate the successor nobody has touched, rotate again.
        await supersedeRefresh.run(t, clientId, hash);
        await delAccessChildren.run(clientId, hash);
      }
    } else if (!reuse) {
      // Under the row lock this cannot lose, so `changes !== 1` is a broken
      // invariant, not a race — answer it the way a spent token is answered.
      if ((await markRotated.run(t, row.id)).changes !== 1) return { error: 'invalid_grant' };
    }
    if (reuse) {
      const revoked = (await delFamily.run(clientId, row.grant_id)).changes;
      return { error: 'invalid_grant', reuse: true, revoked, row };
    }

    if (stillAllowed && !(await stillAllowed(row))) {
      await delTokensForClientUser.run(clientId, row.user_id, row.org_id);
      return { error: 'invalid_grant', error_description: 'Membership revoked', row };
    }
    const out = await issueTokens({
      clientId, userId: row.user_id, orgId: row.org_id,
      orgScope: row.org_scope, orgIds: grantOrgs(row).ids,
      scopes: row.scopes, resource: row.resource,
      grantId: row.grant_id, parentHash: hash, at: t,
    });
    return { tokens: out, row };
  });
}

// Resolve a Bearer access token. Returns null for unknown/expired — the caller
// turns that into a 401 challenge.
async function verifyAccessToken(token) {
  const row = await getToken.get(sha256(String(token || '')), 'access');
  if (!row) return null;
  if (row.expires_at < now()) { await delToken.run(row.token_hash); return null; }
  await touchToken.run(now(), row.id);
  return row;
}

async function revokeToken(token) {
  const hash = sha256(String(token || ''));
  const row = await q.prepare('SELECT client_id, user_id, org_id FROM oauth_tokens WHERE token_hash = ?').get(hash);
  if (!row) return false;
  // RFC 7009: revoking one token of a grant revokes the grant. Drop every token
  // this client holds for this (user, org) so a stale refresh can't resurrect it.
  await delTokensForClientUser.run(row.client_id, row.user_id, row.org_id);
  return true;
}

async function revokeGrant(clientId, userId, orgId) {
  const info = await delTokensForClientUser.run(clientId, userId, orgId);
  return info.changes > 0;
}

async function listGrants(userId) {
  const rows = await listTokensForUser.all(userId, now());
  const out = [];
  for (const r of rows) {
    const g = grantOrgs(r);
    out.push({
      clientId: r.client_id,
      orgId: r.org_id,
      orgScope: g.scope,
      orgIds: g.ids,
      scopes: r.scopes.split(','),
      createdAt: r.created_at,
      lastUsedAt: r.last_used_at,
      // eslint-disable-next-line no-await-in-loop
      client: await getClient(r.client_id),
    });
  }
  return out;
}

// Housekeeping: expired rows are dead weight and a refresh token that outlived
// its window must not linger in a table someone might query loosely.
//
// A rotated refresh token (a tombstone, see rotateRefresh) goes on the SAME
// rule as a live one — its own `expires_at` — and that is deliberate: until
// then it is the only evidence that lets a replay be recognised as reuse. Past
// it the token would be refused as expired anyway.
async function purgeExpired(at) {
  const t = at || now();
  await q.prepare('DELETE FROM oauth_tokens WHERE expires_at < ?').run(t);
  await q.prepare('DELETE FROM oauth_codes WHERE expires_at < ?').run(t);
}

/*
 * Dynamic client registration is open (RFC 7591; MCP clients register
 * themselves), rate-limited per address and bounded per client — but until this
 * the TABLE only grew: every abandoned connect attempt, every reinstall of a
 * client that registers afresh, stayed forever. Two populations go:
 *
 *   • registered and never completed an authorization within UNAUTHORIZED_TTL —
 *     a connect attempt somebody abandoned, or a registration nobody meant;
 *   • completed one, but no token has been issued for DORMANT_TTL.
 *
 * Neither ever goes while it has a LIVE GRANT (an unexpired access token, or an
 * unexpired refresh token that is neither rotated nor superseded) or an
 * unexpired authorization code — a client mid-consent must not lose its
 * registration between the consent and the code exchange. The predicate is in
 * the DELETE itself, so a token issued between choosing and deleting keeps its
 * client. A deleted client that comes back gets `invalid_client` and
 * re-registers, which is what an MCP client does with that answer.
 *
 * Bounded per run (`limit`); the hourly sweep takes the rest next time.
 * Returns the number of clients deleted.
 */
const UNAUTHORIZED_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const DORMANT_TTL_MS = 90 * 24 * 60 * 60 * 1000;
const SWEEP_LIMIT = 500;

async function sweepClients(at, { limit = SWEEP_LIMIT } = {}) {
  const t = at || now();
  const gone = await q.prepare(`DELETE FROM oauth_clients WHERE client_id IN (
      SELECT c.client_id FROM oauth_clients c
      WHERE ((c.authorized_at IS NULL AND c.created_at < ?)
          OR (c.authorized_at IS NOT NULL AND COALESCE(c.last_active_at, c.authorized_at) < ?))
        AND NOT EXISTS (SELECT 1 FROM oauth_tokens k
          WHERE k.client_id = c.client_id AND k.expires_at > ? AND k.revoked_at IS NULL
            AND (k.kind = 'access' OR k.rotated_at IS NULL))
        AND NOT EXISTS (SELECT 1 FROM oauth_codes d WHERE d.client_id = c.client_id AND d.expires_at > ?)
      ORDER BY c.created_at LIMIT ?)
    RETURNING client_id`).all(t - UNAUTHORIZED_TTL_MS, t - DORMANT_TTL_MS, t, t, limit);
  // What is left behind is dead by the predicate above (expired, rotated or
  // superseded rows), and `client_id` carries no foreign key to cascade it.
  for (const { client_id: id } of gone) {
    // eslint-disable-next-line no-await-in-loop
    await q.prepare('DELETE FROM oauth_tokens WHERE client_id = ?').run(id);
    // eslint-disable-next-line no-await-in-loop
    await q.prepare('DELETE FROM oauth_codes WHERE client_id = ?').run(id);
  }
  return gone.length;
}

module.exports = {
  AVAILABLE_SCOPES, DEFAULT_SCOPES, ORG_SCOPES, ACCESS_TTL_MS, REFRESH_TTL_MS, GRACE_MS, grantOrgs, resolveOrgs,
  registerClient, getClient, validRedirectUri,
  issueCode, consumeCode,
  issueTokens, rotateRefresh, verifyAccessToken, revokeToken, revokeGrant, listGrants,
  purgeExpired, sweepClients, UNAUTHORIZED_TTL_MS, DORMANT_TTL_MS,
};
