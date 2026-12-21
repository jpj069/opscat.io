'use strict';
/**
 * Widget refresh — a SILENT push that tells the OpsCat mobile app "your numbers
 * changed, fetch them". The Home and Lock Screen widgets draw what the app last
 * wrote; without this they are only as fresh as the last time the person opened
 * the app, which on a quiet night is hours.
 *
 * What travels: nothing to read. `{kind:'refresh', orgId, server}` — no title,
 * no count, no device name. The app wakes for a few seconds, asks the server
 * itself (with its own token) and redraws. So a relay in the middle learns that
 * SOMETHING changed in an organization, and when; never what.
 *
 * When: an alert is raised, acknowledged or ends; an event at or above
 * SEVERITY_MIN appears or changes; somebody finishes or downgrades one. Those
 * are the numbers the widgets show.
 *
 * How often: at most one per organization per MIN_GAP, and never immediately —
 * a burst of changes (an outage is a burst) is SETTLE_MS of coalescing and then
 * one push carrying "look again". iOS rations background pushes per app on its
 * own (a few an hour); sending more than it will deliver only spends the budget
 * on the changes that matter least.
 */
const q = require('../db/shim');
const appPush = require('./app-push');
const contacts = require('./contacts');
const { now } = require('../util');

const MIN_GAP = 5 * 60 * 1000;
const SETTLE_MS = 20 * 1000;
const SEVERITY_MIN = 60;

const qDevices = q.prepare(`SELECT c.* FROM contact_methods c
  JOIN memberships m ON m.user_id = c.user_id
  JOIN users u ON u.id = c.user_id
  WHERE m.org_id = ? AND u.active = 1 AND c.kind = 'app' ORDER BY c.id`);

/** orgId → { last: ms of the last send, due: ms of the pending one or null, timer } */
const state = new Map();

/**
 * Something the widgets show changed in this organization. Returns when the push
 * will go (ms), or null when this server cannot ring a phone at all. Never
 * throws: it is called from the hot path of ingest and of the alert chain.
 */
function poke(orgId, at = now()) {
  if (!orgId || !appPush.available()) return null;
  let s = state.get(orgId);
  if (!s) { s = { last: 0, due: null, timer: null }; state.set(orgId, s); }
  if (s.due !== null) return s.due; // already coming: this change rides along
  s.due = Math.max(at + SETTLE_MS, s.last + MIN_GAP);
  s.timer = setTimeout(() => { flush(orgId).catch((e) => console.error('widget refresh failed:', e.message)); }, s.due - at);
  if (s.timer.unref) s.timer.unref();
  return s.due;
}

/** Send the refresh to every phone of every active member. Returns how many were tried. */
async function flush(orgId, at = now()) {
  const s = state.get(orgId) || { last: 0, due: null, timer: null };
  if (s.timer) clearTimeout(s.timer);
  s.timer = null; s.due = null; s.last = at;
  state.set(orgId, s);
  let n = 0;
  for (const m of await qDevices.all(orgId)) {
    let device = null;
    try { device = JSON.parse(contacts.decodeAddress(m) || 'null'); } catch { /* an unreadable row is no phone */ }
    if (!appPush.isDevice(device)) continue;
    n += 1;
    // One phone failing must not keep the others from hearing it.
    appPush.refresh(device, { orgId }, m.id).catch((e) => console.error('widget refresh to one phone failed:', e.message));
  }
  return n;
}

/** An event changed. Only the bands the widgets count loudly are worth a wake-up. */
function onEvent(ev) {
  if (ev && Number(ev.severity) >= SEVERITY_MIN) poke(ev.org_id);
}

function _reset() {
  for (const s of state.values()) if (s.timer) clearTimeout(s.timer);
  state.clear();
}

module.exports = { poke, flush, onEvent, MIN_GAP, SETTLE_MS, SEVERITY_MIN, _state: state, _reset };
