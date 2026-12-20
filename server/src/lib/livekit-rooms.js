'use strict';
/* OpsCat Bridge → LiveKit's RoomService: the half of "close" and "remove" that
 * happens on the MEDIA server (docs/BRIDGE.md).
 *
 * Closing a room in OpsCat used to close the ROW: no new token was issued, the
 * feed said "closed" — and everybody already connected stayed connected, with
 * audio, video and screen share, until their 15-minute token ran out (and on a
 * self-hosted LiveKit an expired token does not even end a live connection; it
 * only refuses the next one). Removing a member from an organization was the
 * same story. So the database answers "who may be in this room" and this module
 * tells LiveKit:
 *
 *   closeRoom(room)              → DeleteRoom      (disconnects everyone)
 *   removeFromOrgRooms(uid, org) → RemoveParticipant in every OPEN room of org
 *   removeEverywhere(uid)        → RemoveParticipant in every open room the
 *                                  account can reach (deactivation is global)
 *   closeOrgRooms(org)           → DeleteRoom for every open room of the org
 *
 * Breakouts are NOT LiveKit rooms (one media room per bridge, a breakout is a
 * server-side subscription group), so closing one sends nothing: the members
 * fall back to the lobby of the same room, which they are still allowed in.
 * e2e-bridge asserts that absence — a DeleteRoom there would hang up the whole
 * war room.
 *
 * The wire is LiveKit's Twirp JSON API, `POST <host>/twirp/livekit.RoomService/
 * <Method>`, authorised by a JWT signed with the API secret the server already
 * holds. Hand-rolled rather than `RoomServiceClient` for two reasons: the SDK's
 * DeleteRoom token carries `roomCreate` for EVERY room (ours is scoped to the
 * one room it deletes, and lives a minute), and its retry is a region failover
 * for LiveKit Cloud, not a retry of the one self-hosted sidecar we talk to.
 *
 * Host: OPSCAT_LIVEKIT_INTERNAL_URL (compose: http://livekit:7880, the sidecar
 * on the compose network), falling back to the public OPSCAT_LIVEKIT_URL with
 * ws(s):// turned into http(s):// — the API is the signal host over HTTP. Both
 * are operator configuration, never tenant input, so this is not a user-URL
 * fetch and does not go through lib/ssrf.js. Room names come from database
 * rows only (`roomName(row)`), never from a request.
 *
 * Every entry point is fire-and-forget and returns NOTHING (not a promise): the
 * request that closed the room or removed the member has already done its
 * work, and a media server that is down must not turn that into a 500 — nor
 * may a caller be able to `await` it into the request path by accident. A
 * failure is retried with backoff and, if it never succeeds, LOGGED with the
 * method, the room and the reason (never the token). The retries live in this
 * process; a restart mid-backoff drops them, and the webhook guard in
 * routes/bridge.js is the second line: a participant who (re)connects to a
 * closed room, or without a membership, is disconnected on arrival.
 */
const { AccessToken } = require('livekit-server-sdk');
const config = require('../config');
const store = require('../db/shim');

const enabled = () => !!(config.livekit.url && config.livekit.apiKey && config.livekit.apiSecret);

// The ONE definition of a bridge's LiveKit room name. routes/bridge.js issues
// tokens for it and parses it back out of webhooks; this module deletes it.
const roomName = (room) => `br-${room.org_id}-${room.id}`;

const q = {
  openForOrg: store.prepare("SELECT id, org_id FROM bridges WHERE org_id = ? AND status = 'open' ORDER BY id LIMIT 500"),
  // Deactivation is global: every org the account is a member of, plus any
  // room it is recorded in (a super-admin acting in a foreign org has no
  // membership there, only a participant row).
  openForUser: store.prepare(`SELECT b.id, b.org_id FROM bridges b WHERE b.status = 'open'
      AND (b.org_id IN (SELECT org_id FROM memberships WHERE user_id = ?)
        OR b.id IN (SELECT room_id FROM bridge_participants WHERE user_id = ?))
    ORDER BY b.id LIMIT 500`),
};

const TIMEOUT_MS = 5000;
// Pauses BETWEEN attempts — four attempts over ~36s. Long enough to ride out a
// sidecar restart, short enough that a removed person is not left in the room
// for minutes. The harness shortens it (`_setBackoff`).
let backoff = [1000, 5000, 30000];

function apiBase() {
  const u = config.livekit.internalUrl || config.livekit.url;
  if (!u) return null;
  return String(u).replace(/^ws(s?):\/\//i, 'http$1://').replace(/\/+$/, '');
}

async function adminJwt(grant) {
  // No identity: this token joins nothing. A minute is plenty for one request.
  const at = new AccessToken(config.livekit.apiKey, config.livekit.apiSecret, { ttl: '1m' });
  at.addGrant(grant);
  return at.toJwt();
}

// One attempt. Resolves { ok } or { ok:false, retry, reason } — never throws.
async function attempt(method, body, grant) {
  let r;
  try {
    r = await fetch(`${apiBase()}/twirp/livekit.RoomService/${method}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${await adminJwt(grant)}` },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
  } catch (e) {
    return { ok: false, retry: true, reason: (e && (e.cause && e.cause.code)) || (e && e.name) || 'network error' };
  }
  // 404 is Twirp's not_found: the room is already gone, or the person already
  // left. Either way the state we asked for is the state LiveKit is in.
  if (r.ok || r.status === 404) return { ok: true };
  let detail = '';
  try {
    const j = await r.json();
    detail = [j && j.code, j && j.msg].filter(Boolean).join(': ');
  } catch { /* not JSON */ }
  // 5xx and 429 may pass; any other 4xx (401 = wrong key/secret) will not, and
  // retrying it only delays the log line somebody needs to read.
  return { ok: false, retry: r.status >= 500 || r.status === 429,
    reason: `HTTP ${r.status}${detail ? ` ${detail.slice(0, 200)}` : ''}` };
}

async function deliver(method, body, grant) {
  const what = `${method} room=${body.room}${body.identity ? ` identity=${body.identity}` : ''}`;
  let res;
  for (let i = 0; ; i++) {
    res = await attempt(method, body, grant);
    if (res.ok) return;
    if (!res.retry || i >= backoff.length) break;
    await new Promise((r) => setTimeout(r, backoff[i]).unref());
  }
  console.error(`[bridge] LiveKit ${what} failed (${res.reason}) — the media server may still hold this session`);
}

function send(method, body, grant) {
  if (!enabled() || !apiBase()) return;
  deliver(method, body, grant).catch((e) => console.error(`[bridge] LiveKit ${method} crashed: ${e && e.message}`));
}

function deleteRoomByName(name) {
  send('DeleteRoom', { room: name }, { room: name, roomAdmin: true, roomCreate: true });
}
function removeParticipantByName(name, identity) {
  send('RemoveParticipant', { room: name, identity: String(identity) }, { room: name, roomAdmin: true });
}

// Run a lookup-then-send in the background; a failing lookup is logged, never thrown.
function background(label, fn) {
  if (!enabled()) return;
  Promise.resolve().then(fn).catch((e) => console.error(`[bridge] ${label} failed: ${e && e.message}`));
}

module.exports = {
  roomName,
  closeRoom(room) { deleteRoomByName(roomName(room)); },
  // For the webhook guard: the row is already in hand.
  removeParticipant(room, identity) { removeParticipantByName(roomName(room), identity); },
  removeFromOrgRooms(userId, orgId) {
    background('remove from org rooms', async () => {
      for (const r of await q.openForOrg.all(orgId)) removeParticipantByName(roomName(r), userId);
    });
  },
  removeEverywhere(userId) {
    background('remove from all rooms', async () => {
      for (const r of await q.openForUser.all(userId, userId)) removeParticipantByName(roomName(r), userId);
    });
  },
  closeOrgRooms(orgId) {
    background('close org rooms', async () => {
      for (const r of await q.openForOrg.all(orgId)) deleteRoomByName(roomName(r));
    });
  },
  // An org about to be DELETED: its rows are gone once the transaction commits,
  // so the names are read before and the rooms deleted after.
  async openRoomNames(orgId) { return (await q.openForOrg.all(orgId)).map(roomName); },
  deleteRooms(names) { for (const n of names || []) deleteRoomByName(n); },
  _setBackoff(ms) { backoff = ms; },
  _apiBase: apiBase,
};
