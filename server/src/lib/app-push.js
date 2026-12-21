'use strict';
/**
 * App push — an alert on the OpsCat mobile app (contact-method kind `app`).
 *
 * Web Push (lib/webpush.js) needs no vendor account because the browser's push
 * service takes any sender with a VAPID key. A native app is different: Apple
 * delivers only for the key of the team that SIGNED the app, and there is one
 * OpsCat app in the store for every OpsCat server in the world. So exactly one
 * place can talk to Apple — the hosted service — and everything else reaches a
 * phone THROUGH it:
 *
 *   direct  the hosted service holds the key and talks to Apple itself
 *           (src/ee/apns.js — private, absent from the community build)
 *   relay   any other server POSTs the notification to a relay that holds the
 *           key (OPSCAT_PUSH_RELAY_URL). The relay sees the title and the first
 *           line of the alert in clear, which is why it is OPT-IN: a community
 *           install contacts no external service until its operator sets it.
 *   none    neither configured. Registering a phone is REFUSED rather than
 *           accepted — a method that takes a device and then rings nothing is
 *           the failure this module exists to prevent (docs/ONCALL-V1.md §7).
 *
 * The transport is chosen per send, not at boot, so the answer follows the
 * configuration and a harness can drive both.
 */
const q = require('../db/shim');
const config = require('../config');

let direct = null;
try { direct = require('../ee/apns'); } catch (e) { /* community build: relay only */ }

// Android is shaped for and not built: FCM needs a Firebase project of its
// own. Listing it here before a sender exists would accept phones we cannot ring.
const PLATFORMS = ['ios'];
const ENVIRONMENTS = ['production', 'sandbox'];

/**
 * What the app hands over. An APNs device token is 32 bytes of hex today and
 * documented as variable-length, so the bound is generous; the character class
 * is not — the token becomes a URL path segment at Apple and a JSON field at
 * the relay.
 */
function isDevice(v) {
  return !!v && typeof v === 'object'
    && PLATFORMS.includes(v.platform)
    && typeof v.token === 'string' && /^[0-9a-f]{64,400}$/.test(v.token)
    && ENVIRONMENTS.includes(v.environment);
}

function transport() {
  if (direct && direct.configured()) return 'direct';
  if (config.pushRelayUrl) return 'relay';
  return null;
}

/** May a phone be registered here at all? Said BEFORE somebody installs the app and waits. */
const available = () => transport() !== null;

const dropMethod = q.prepare('DELETE FROM contact_methods WHERE id = ?');

/**
 * What travels: enough for the lock screen (title, one line) and enough for a
 * tap to open THE alert — its id, the organization it belongs to and the
 * server it came from, because one phone can be signed in to a self-hosted
 * server and the notification has to say which. Never the full message.
 */
function notification({ title, body, alertId = null, orgId = null, approvalId = null }) {
  return {
    title: String(title || 'OpsCat').slice(0, 200),
    body: String(body || '').slice(0, 300),
    alertId: Number.isInteger(alertId) ? alertId : null,
    orgId: orgId ? String(orgId) : null,
    server: config.baseUrl,
    // Only when there is one: an approval request opens the approval, not an alert.
    ...(Number.isInteger(approvalId) ? { approvalId } : {}),
  };
}

async function viaRelay(device, note) {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 15000);
  let res;
  try {
    // The URL is operator configuration, not something a user typed, so this is
    // a fixed host in the sense of lib/ssrf.js and uses plain fetch.
    res = await fetch(config.pushRelayUrl, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ device: { platform: device.platform, token: device.token, environment: device.environment }, notification: note }),
      signal: ctl.signal,
    });
  } catch (err) {
    throw new Error(`push relay unreachable: ${err && err.name === 'AbortError' ? 'timeout' : String(err && err.message).slice(0, 120)}`);
  } finally {
    clearTimeout(timer);
  }
  if (res.status === 410) return { gone: true };
  if (!res.ok) {
    let reason = '';
    try { reason = String((await res.json()).error || ''); } catch { /* the status is the reason */ }
    throw new Error(`push relay ${res.status}${reason ? `: ${reason.slice(0, 160)}` : ''}`);
  }
  return { ok: true };
}

/**
 * Deliver one notification to one phone. `methodId` lets a device Apple has
 * RETIRED delete itself, exactly as a dead browser subscription does: keeping
 * the row would spend a rung of every future escalation on an app that was
 * uninstalled.
 */
async function send(device, payload, methodId = null) {
  if (!isDevice(device)) throw new Error('app device is unreadable');
  const how = transport();
  if (!how) throw new Error('app push is not configured on this server (OPSCAT_PUSH_RELAY_URL)');
  const note = notification(payload);
  const out = how === 'direct' ? await direct.send(device, note) : await viaRelay(device, note);
  if (out && out.gone) {
    if (methodId) await dropMethod.run(methodId);
    throw new Error('the app was removed from this phone — the device has been deleted');
  }
}

/**
 * A silent "look again" for the widgets (lib/widget-refresh.js). Carries no
 * text: the organization it is about and the server, nothing a lock screen or
 * a relay could read anything from.
 */
async function refresh(device, { orgId }, methodId = null) {
  if (!isDevice(device)) throw new Error('app device is unreadable');
  const how = transport();
  if (!how) throw new Error('app push is not configured on this server (OPSCAT_PUSH_RELAY_URL)');
  const note = { kind: 'refresh', orgId: orgId ? String(orgId) : null, server: config.baseUrl };
  const out = how === 'direct' ? await direct.send(device, note) : await viaRelay(device, note);
  if (out && out.gone && methodId) await dropMethod.run(methodId);
  return out;
}

module.exports = { PLATFORMS, ENVIRONMENTS, isDevice, transport, available, notification, send, refresh };
