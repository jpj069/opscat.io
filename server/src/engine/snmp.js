'use strict';
// SNMP poller (v2c + v3): polls each enabled target on its interval for
// sysUpTime, sysName + any custom OIDs. Unreachable targets raise pipeline events.
const snmp = require('net-snmp');
const q = require('../db/shim');
const { orgUsableSql } = require('../lib/org-state');
const config = require('../config');
const { now, decrypt } = require('../util');
const pipeline = require('./pipeline');
const { resolvePublic } = require('../lib/ssrf');

const BASE_OIDS = [
  { oid: '1.3.6.1.2.1.1.3.0', label: 'sysUpTime' },
  { oid: '1.3.6.1.2.1.1.5.0', label: 'sysName' },
];

const getTargets = q.prepare(`SELECT t.* FROM snmp_targets t JOIN organizations o ON o.id = t.org_id
  WHERE t.enabled = 1 AND ${orgUsableSql('o')}`);
const insResult = q.prepare(`INSERT INTO snmp_results (target_id, ts, oid, value) VALUES (?, ?, ?, ?)
  ON CONFLICT(target_id, oid, ts) DO UPDATE SET value = excluded.value`);
const setStatus = q.prepare('UPDATE snmp_targets SET last_status = ?, last_seen_at = ? WHERE id = ?');

/* The address a target is polled at. Resolved HERE and handed to net-snmp as an
 * address, because net-snmp resolves a name itself and checks nothing.
 *
 * Held to public space in the cloud edition only. Polling a switch on the LAN is
 * what SNMP is for on a self-hosted box, and there the operator and the "tenant"
 * are the same person; on the hosted service the same request is a tenant
 * sending UDP at the host's own network and reading back whether anything
 * answered. IPv4 is preferred because the session is udp4 unless told otherwise
 * — which is also why a name with only an AAAA record never worked before.
 * Read lazily: edition.js pulls in plans.js → db.js. */
async function pollAddress(host) {
  const list = await resolvePublic(host, !require('../edition').isCloud());
  return list.find((a) => a.family === 4) || list[0];
}

// Build a session for the target's SNMP version; throws on bad credentials.
function openSession(target, addr) {
  const opts = { port: target.port || 161, timeout: 3000, retries: 1,
    ...(addr.family === 6 ? { transport: 'udp6' } : {}) };
  if (target.version === '3') {
    const level = { noAuthNoPriv: snmp.SecurityLevel.noAuthNoPriv,
      authNoPriv: snmp.SecurityLevel.authNoPriv, authPriv: snmp.SecurityLevel.authPriv }[target.v3_level];
    if (!target.v3_user || level === undefined) throw new Error('bad v3 credentials');
    const user = { name: target.v3_user, level };
    if (level !== snmp.SecurityLevel.noAuthNoPriv) {
      user.authProtocol = target.v3_auth_protocol === 'sha' ? snmp.AuthProtocols.sha : snmp.AuthProtocols.md5;
      user.authKey = decrypt(target.v3_auth_key_enc, config.secret);
    }
    if (level === snmp.SecurityLevel.authPriv) {
      user.privProtocol = target.v3_priv_protocol === 'aes' ? snmp.PrivProtocols.aes : snmp.PrivProtocols.des;
      user.privKey = decrypt(target.v3_priv_key_enc, config.secret);
    }
    return snmp.createV3Session(addr.address, user, opts);
  }
  const community = decrypt(target.community_enc, config.secret);
  return snmp.createSession(addr.address, community, { ...opts, version: snmp.Version2c });
}

// The writes are awaited now, and net-snmp hands its result to a plain
// callback — so the callback does its work in an async IIFE and settles the
// promise this function already returned when that work is done. Two things
// that were free before are deliberate here: the outer promise must not settle
// until the last write has landed (the caller's `.catch` is the only error
// handler), and a rejection has to come out through `reject` rather than being
// thrown inside net-snmp's stack, where nothing would see it. `session.close()`
// still runs on both paths, before the promise settles, exactly as it did.
async function pollTarget(target) {
  let addr;
  try { addr = await pollAddress(target.host); }
  catch (e) {
    // No `snmp_unreachable` event: nothing was asked, so nothing failed to answer.
    await setStatus.run(`not polled (${String(e.code || e.message).slice(0, 60)})`, now(), target.id);
    return undefined;
  }
  return new Promise((resolve, reject) => {
    let custom = [];
    try { custom = JSON.parse(target.oids || '[]'); } catch { /* noop */ }
    const oids = [...BASE_OIDS, ...custom].map((o) => o.oid).slice(0, 50);

    let session;
    try { session = openSession(target, addr); }
    catch (e) {
      setStatus.run(`bad credentials (${String(e.message).slice(0, 60)})`, now(), target.id)
        .then(() => resolve(), reject);
      return;
    }
    session.get(oids, (error, varbinds) => {
      const t = now();
      (async () => {
        if (error) {
          await setStatus.run('unreachable', t, target.id);
          await pipeline.ingestEvent({
            name: 'snmp_unreachable', device: target.name, target: target.host, severity: 75,
            description: `snmp_unreachable ${target.host} (${String(error.message).slice(0, 80)})`,
          }, 'snmp', false, target.org_id);
        } else {
          const minute = Math.floor(t / 60000) * 60000;
          for (const vb of varbinds) {
            if (snmp.isVarbindError(vb)) continue;
            await insResult.run(target.id, minute, vb.oid, String(vb.value).slice(0, 500));
          }
          await setStatus.run('ok', t, target.id);
        }
      })().then(() => { session.close(); resolve(); },
        (e) => { session.close(); reject(e); });
    });
  });
}

const lastRun = new Map();

async function tick() {
  const t = now();
  for (const target of await getTargets.all()) {
    const last = lastRun.get(target.id) || 0;
    if (t - last < target.interval_s * 1000) continue;
    lastRun.set(target.id, t);
    pollTarget(target).catch((e) => console.error('snmp poll error', e.message));
  }
}

function start() {
  // tick() is async now: reading the target list can reject, and an unhandled
  // rejection exits the process under NODE_ENV=test and is silent in production.
  const iv = setInterval(() => {
    tick().catch((e) => console.error('snmp tick error', e.message));
  }, 5000);
  iv.unref();
}

module.exports = { start, pollTarget };
