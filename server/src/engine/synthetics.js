'use strict';
// Synthetic monitoring: scheduler runs enabled checks from the LOCAL probe
// (this host). Remote probes run the agent in --probe mode and POST results
// to /v1/synthetics/report; both paths land in recordResult().
const { execFile } = require('child_process');
const dns = require('dns');
const net = require('net');
const tls = require('tls');
const q = require('../db/shim');
const { orgUsableSql } = require('../lib/org-state');
const config = require('../config');
const { now, DEFAULT_ORG_ID, httpTarget, RateLimiter } = require('../util');
const pipeline = require('./pipeline');
const { assertPublicHost, resolvePublic, guardedLookup, isPrivateAddress, request } = require('../lib/ssrf');
const { resolveUserAgent } = require('../lib/useragent');
const { getOrgSetting } = require('../db');

const insResult = q.prepare(`INSERT INTO synthetic_results
  (check_id, location_id, ts, ok, latency_ms, meta) VALUES (?, ?, ?, ?, ?, ?)`);
// Only for organizations that are usable (security.js): a suspended tenant's
// checks are requests we would keep sending from our own address.
const getChecks = q.prepare(`SELECT c.* FROM synthetic_checks c JOIN organizations o ON o.id = c.org_id
  WHERE c.enabled = 1 AND ${orgUsableSql('o')}`);
// check→location assignment: no rows = run everywhere (incl. this local probe)
const assignedLocs = q.prepare('SELECT location_id FROM check_locations WHERE check_id = ?');
// The empty set is a FALLBACK, not the way "all agents" is expressed. Since
// migration 034 every check carries explicit rows and routes/synthetics.js
// writes them on create and on update, so an empty set means something went
// wrong — a location deleted out from under the last assignment, a row written
// by hand. Running everywhere is the right answer to that: a check that runs
// NOWHERE reports nothing, alerts on nothing and looks exactly like a healthy
// one, which is the worse of the two failures by a distance.
async function runsOnLocation(checkId, locationId) {
  const rows = await assignedLocs.all(checkId);
  return rows.length === 0 || rows.some((r) => r.location_id === locationId);
}
const getCheck = q.prepare('SELECT * FROM synthetic_checks WHERE id = ?');
const lastFails = q.prepare(`SELECT ok FROM synthetic_results
  WHERE check_id = ? AND location_id = ? ORDER BY ts DESC LIMIT 3`);

// One local probe location per org — results always link to a location the
// owning org can actually see (tenant isolation).
const findLocalLoc = q.prepare("SELECT id FROM synthetic_locations WHERE kind = 'local' AND org_id = ?");
const insLocalLoc = q.prepare(`INSERT INTO synthetic_locations (org_id, city, cc, kind, active, created_at)
  VALUES (?, ?, ?, 'local', 1, ?)`);
const touchLoc = q.prepare('UPDATE synthetic_locations SET last_seen_at = ? WHERE id = ?');

async function findOrCreateLocalLocation(orgId) {
  const row = await findLocalLoc.get(orgId);
  if (row) return row.id;
  // `.insert()`, not `run().lastInsertRowid` — the shim refuses that one, and
  // `undefined` in `synthetic_results.location_id` is a NULL nobody notices
  // until the uptime chart comes back empty.
  return insLocalLoc.insert(orgId, config.localProbe.city, config.localProbe.cc, now());
}

const localLocByOrg = new Map();   // orgId -> Promise<locationId>
function ensureLocalLocation(orgId = DEFAULT_ORG_ID) {
  let pending = localLocByOrg.get(orgId);
  if (!pending) {
    /* The map holds the PROMISE, not the id, and that is the whole difference
     * the conversion makes here. Synchronously this function could not overlap
     * with itself; awaited it can — `tick()` and `runAllNow()` both call it, and
     * two racing cache misses would each find no row and each INSERT one, giving
     * an org two "local" probe locations and splitting its own history across
     * them. Caching the in-flight promise restores the single-insert property
     * the synchronous version had for free. A FAILURE is not cached, or one
     * transient error would make the probe locationless for the process's life.
     */
    pending = findOrCreateLocalLocation(orgId);
    pending.catch(() => localLocByOrg.delete(orgId));
    localLocByOrg.set(orgId, pending);
  }
  return pending.then(async (id) => { await touchLoc.run(now(), id); return id; });
}

// ---- runners ----------------------------------------------------------------

function run(cmd, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(cmd, args, { timeout: timeoutMs, maxBuffer: 256 * 1024 }, (err, stdout, stderr) => {
      resolve({ err, stdout: String(stdout || ''), stderr: String(stderr || '') });
    });
  });
}

const isSafeTarget = (t) => /^[a-zA-Z0-9._:\/?#\[\]@!$&'()*+,;=%-]+$/.test(t) && !t.startsWith('-');

// A hostname LABEL may hold letters, digits and inner hyphens; a bare IPv4/IPv6
// literal passes the same test (`[` `]` and `:` are handled by the callers that
// strip them). Single-label names are deliberately allowed — `core-switch-01`
// is a perfectly good target on a self-hosted probe, and only DNS can say
// whether a name resolves.
const HOSTNAME_RE = /^\[?[a-zA-Z0-9](?:[a-zA-Z0-9.:_-]*[a-zA-Z0-9\]])?$/;

// What the runners need in order to have a target at all, applied when the check
// is WRITTEN instead of being discovered on every probe forever after.
//
// The runner already returns `invalid url` / `invalid target` for these, which
// is the wrong place for a typo to surface: the check is created, it is listed
// as a check, and it then fails every interval — i.e. it reads as "the endpoint
// is down" rather than "this was never a valid address". Onboarding shipped a
// live check on the bare placeholder `https://` for exactly that reason.
//
// SYNTAX ONLY — no DNS, no reachability. `assertPublicHost` still owns the
// question of whether a resolvable host may be probed, at run time, where the
// answer can change after the check was written.
function targetError(type, target) {
  const t = String(target == null ? '' : target).trim();
  if (!t) return 'target required';
  if (/\s/.test(t) && type !== 'dns') return 'target must not contain spaces';
  if (!isSafeTarget(t.replace(/\s/g, ''))) return 'target contains characters that are not allowed';
  if (type === 'dns') {
    // "name" or "name @ resolver" — the same split checkDns does.
    const [name, server] = t.split('@').map((x) => x.trim());
    if (!HOSTNAME_RE.test(name)) return 'enter a name to resolve, e.g. acme.com';
    if (server !== undefined && !HOSTNAME_RE.test(server)) return 'the resolver after @ is not a host';
    return null;
  }
  if (type === 'tcp') {
    const [host, portStr, extra] = t.replace(/^[a-z]+:\/\//, '').split(':');
    if (extra !== undefined) return 'expected host or host:port';
    const port = portStr === undefined ? 443 : Number(portStr);
    if (!HOSTNAME_RE.test(host || '')) return 'enter a host, e.g. db.acme.com:5432';
    if (!Number.isInteger(port) || port < 1 || port > 65535) return 'port must be between 1 and 65535';
    return null;
  }
  if (type === 'http') {
    // Validate what will actually be FETCHED, not what was typed — and through
    // the same function that decides it (util.httpTarget), because this branch
    // used to prepend the scheme itself. Two copies of that rule are what put
    // `Failed to parse URL from link11.com` on the customer's screen once
    // already; a third one here would be the same mistake in the guard.
    const url = httpTarget(t);
    if (!url) return 'enter a URL, e.g. https://acme.com/health';
    if (!HOSTNAME_RE.test(new URL(url).hostname)) return 'the URL has no valid host';
    return null;
  }
  // icmp / traceroute — the host is everything up to the first slash
  const host = t.replace(/^[a-z]+:\/\//, '').split('/')[0];
  if (!HOSTNAME_RE.test(host)) return 'enter a host or IP address, e.g. acme.com';
  return null;
}

/* Is this target a LITERAL private address — the one thing about a target that
 * can be judged without asking DNS? Used where a check meets a MANAGED Sensor
 * Agent (our cloud account, shared by every tenant who booked it): the route
 * refuses the pin, the work list leaves the check out and the report path drops
 * its results. A NAME that resolves into private space can only be judged where
 * the connection is made — which is why the agent (0.8.0+) carries the same
 * rule, and why this is defence in depth rather than the fix.
 *
 * The host goes through the WHATWG URL parser on purpose: `2130706433`,
 * `0x7f.1` and `127.1` are all 127.0.0.1 to `ping` and to the socket, and the
 * parser is what turns them into the dotted quad they really are. For dns the
 * question is the RESOLVER after `@`, not the name being resolved. */
/* "All agents" for a NEW check, as explicit location ids: what the org owns plus
 * the managed locations it has booked — minus the managed ones when the target
 * is a private literal (ours, shared, public internet only). ONE definition,
 * because two callers create checks: the console route and the MCP tool. The
 * tool used to write no rows at all, which `runsOnLocation()` reads as
 * "anywhere": every booked managed node, and the route's private-target rule
 * never asked. Deliberately narrower than /locations, which also lists
 * unbooked managed locations so the UI can offer them. */
const runnableLocationsStmt = q.prepare(`SELECT l.id, l.kind FROM synthetic_locations l
  WHERE l.active = 1 AND (l.org_id = ?
    OR (l.kind = 'managed' AND l.visible = 1
        AND EXISTS (SELECT 1 FROM org_location_access a
                     WHERE a.org_id = ? AND a.location_id = l.id)))`);
async function runnableLocationIds(orgId, { privateTarget = false } = {}) {
  return (await runnableLocationsStmt.all(orgId, orgId))
    .filter((r) => !(privateTarget && r.kind === 'managed')).map((r) => r.id);
}

function privateTargetLiteral(type, target) {
  const t = String(target == null ? '' : target).trim();
  let host;
  if (type === 'dns') {
    const server = t.split('@')[1];
    if (server === undefined) return false;
    host = server.trim();
  } else if (type === 'http') {
    host = httpTarget(t);
    if (!host) return false;
  } else {
    host = t.replace(/^[a-z]+:\/\//i, '').split('/')[0];
  }
  let hostname;
  try {
    hostname = new URL(/^https?:\/\//i.test(host) ? host : `http://${host}`).hostname;
  } catch { return false; }
  hostname = hostname.replace(/^\[|\]$/g, '');
  return net.isIP(hostname) !== 0 && isPrivateAddress(hostname);
}

// SSRF guard: private / loopback / link-local space is refused so a probe cannot
// be pointed at the cloud metadata endpoint (169.254.169.254), localhost, or a
// neighbouring compose service. The implementation moved to lib/ssrf.js when the
// automation and alert webhooks turned out to need the same guard — one copy,
// re-exported here because vendor-feeds.js has imported it from this module
// since it was written.

/* icmp, traceroute and dns had NO address check until the 2026-12 review — the
 * target went straight to `ping`, `traceroute` and a resolver, so a tenant could
 * map the host's own network from inside it (which compose service answers,
 * what the internal resolver knows). They are held to public space in the CLOUD
 * edition, where there is a tenant boundary to defend.
 *
 * Not in the community edition, and deliberately: pinging a switch on the LAN is
 * what a self-hoster installs this for, these three types have always allowed
 * it, and the person who would be "attacking" is the admin of the box. (`http`
 * and `tcp` have refused private space on every edition since they were written
 * and keep doing so — that is history, not a second rule.)
 *
 * Read lazily: edition.js pulls in plans.js → db.js. */
const mustBePublic = () => require('../edition').isCloud();

// The ONE address a probe program is handed. The name is resolved here, checked,
// and the ADDRESS goes on the command line — `ping name` would resolve it again,
// in a program that checks nothing.
async function probeAddress(host) {
  return (await resolvePublic(host, !mustBePublic()))[0];
}

// How much of a response is read before the socket is dropped. The latency of an
// http check has always included the download; it is bounded now.
const HTTP_DRAIN_BYTES = 8 * 1024 * 1024;

// Days until the server certificate expires (null when unknown/plain http).
// rejectUnauthorized:false on purpose — an already-invalid chain should still
// report its dates instead of hiding them.
function certDaysLeft(host, port, timeoutMs) {
  return new Promise((resolve) => {
    let sock;
    const finish = (v) => { try { sock.destroy(); } catch { /* noop */ } resolve(v); };
    try {
      sock = tls.connect({ host, port, servername: host, timeout: timeoutMs, rejectUnauthorized: false,
        lookup: guardedLookup() }, () => {
        const cert = sock.getPeerCertificate();
        if (!cert || !cert.valid_to) return finish(null);
        finish(Math.floor((Date.parse(cert.valid_to) - Date.now()) / 86400000));
      });
      sock.on('error', () => finish(null));
      sock.on('timeout', () => finish(null));
    } catch { resolve(null); }
  });
}

// Simple dot-path lookup ("a.b.0.c") — deliberately no JSONPath dependency.
function jsonPath(obj, path) {
  let cur = obj;
  for (const part of String(path).replace(/^\$\.?/, '').split('.').filter(Boolean)) {
    if (cur == null || typeof cur !== 'object') return undefined;
    cur = cur[part];
  }
  return cur;
}

// Evaluate configured assertions against the response; returns a failure
// message or null when everything passes.
function failedAssertion(assertions, status, bodyText) {
  if (assertions.status && status !== assertions.status) {
    return `status ${status} != ${assertions.status}`;
  }
  if (assertions.keyword && !bodyText.includes(assertions.keyword)) {
    return `keyword "${assertions.keyword}" not found`;
  }
  if (assertions.jsonPath) {
    let val;
    try { val = jsonPath(JSON.parse(bodyText), assertions.jsonPath); }
    catch { return 'response is not valid JSON'; }
    if (String(val) !== String(assertions.jsonValue)) {
      return `${assertions.jsonPath} = ${JSON.stringify(val)} != ${JSON.stringify(assertions.jsonValue)}`;
    }
  }
  return null;
}

async function checkHttp(check) {
  // One rule, one place (util.httpTarget). This line used to BE the rule, and
  // the Sensor Agent did not have it — same check, green here, "Failed to parse
  // URL from link11.com" from every remote agent.
  const url = httpTarget(check.target);
  if (!url) return { ok: false, latency: null, meta: { error: 'invalid url' } };
  let assertions = null;
  try { assertions = check.assertions ? JSON.parse(check.assertions) : null; } catch { /* noop */ }
  const started = process.hrtime.bigint();
  try {
    const parsed = new URL(url);   // httpTarget already proved this parses
    const host = parsed.hostname.replace(/^\[|\]$/g, '');
    await assertPublicHost(host);
    // One request, redirects NOT followed (a 3xx into internal space must not
    // be; a redirect still counts as reachable, which is the right health
    // signal) — and on a connection made to the address that was just checked
    // (lib/ssrf.js § request), so a name that answers differently the second
    // time has no second time.
    const wantsBody = !!(assertions && (assertions.keyword || assertions.jsonPath));
    const resp = await request(url, {
      timeoutMs: check.timeout_ms,
      maxBodyBytes: wantsBody ? 262144 : 0,   // only kept when an assertion reads it
      maxDrainBytes: HTTP_DRAIN_BYTES,
      // check → org → ours (lib/useragent.js). getOrgSetting is SYNCHRONOUS and
      // answers from the boot cache; it must stay that way.
      headers: { 'User-Agent': resolveUserAgent(check.user_agent,
        getOrgSetting(check.org_id, 'synthetic_user_agent', '')) },
    });
    const body = resp.text;
    const ms = Number(process.hrtime.bigint() - started) / 1e6;
    const meta = { status: resp.status };
    if (parsed.protocol === 'https:') {
      const days = await certDaysLeft(host, Number(parsed.port) || 443, check.timeout_ms);
      if (days != null) meta.certDaysLeft = days;
    }
    let ok = resp.status < 400;
    if (ok && assertions) {
      const failed = failedAssertion(assertions, resp.status, body);
      if (failed) { ok = false; meta.failed = failed; }
    } else if (!ok && assertions && assertions.status === resp.status) {
      ok = !failedAssertion(assertions, resp.status, body); // explicitly expected non-2xx
    }
    return { ok, latency: ms, meta };
  } catch (e) {
    const ms = Number(process.hrtime.bigint() - started) / 1e6;
    return { ok: false, latency: ms, meta: { error: String(e.code || e.message || e.name).slice(0, 100) } };
  }
}

async function checkIcmp(check) {
  const host = check.target.replace(/^https?:\/\//, '').split('/')[0];
  if (!isSafeTarget(host)) return { ok: false, latency: null, meta: { error: 'invalid target' } };
  let addr;
  try { addr = await probeAddress(host); }
  catch (e) { return { ok: false, latency: null, meta: { error: String(e.code || e.message).slice(0, 100) } }; }
  const count = 5;
  const { stdout } = await run('ping', ['-n', '-q', '-c', String(count), '-i', '0.2',
    '-W', String(Math.ceil(check.timeout_ms / 1000)), addr.address], check.timeout_ms + 4000);
  const lossM = /(\d+(?:\.\d+)?)% packet loss/.exec(stdout);
  const rttM = /rtt [^=]*= ([\d.]+)\/([\d.]+)\/([\d.]+)\/([\d.]+)/.exec(stdout);
  const loss = lossM ? parseFloat(lossM[1]) : 100;
  if (!rttM) return { ok: false, latency: null, meta: { loss } };
  return {
    ok: loss < 100, latency: parseFloat(rttM[2]),
    meta: { loss, jitter: parseFloat(rttM[4]), min: parseFloat(rttM[1]), max: parseFloat(rttM[3]) },
  };
}

async function checkDns(check) {
  // target format: "name" or "name @ server"
  const [name, server] = check.target.split('@').map((s) => s.trim());
  const resolver = new dns.promises.Resolver({ timeout: check.timeout_ms, tries: 1 });
  // `ownResolver` stays true when the query goes to OUR resolver — which, in a
  // container, is the runtime's embedded one and knows every service on the
  // compose network by name.
  let ownResolver = true;
  if (server) {
    // setServers takes "ip", "ip:port" and "[v6]:port"; judge the address in all three.
    const bare = server.replace(/^\[([^\]]+)\](?::\d+)?$/, '$1').replace(/^(\d+\.\d+\.\d+\.\d+):\d+$/, '$1');
    if (mustBePublic() && net.isIP(bare) && isPrivateAddress(bare)) {
      return { ok: false, latency: null, meta: { error: 'the resolver is a private address' } };
    }
    try { resolver.setServers([server]); ownResolver = false; } catch { /* keep defaults */ }
  }
  const started = process.hrtime.bigint();
  try {
    const addrs = await resolver.resolve4(name);
    // An answer from our own resolver that points into private space is the
    // host's network describing itself; it is not shown to a tenant.
    if (mustBePublic() && ownResolver && addrs.some((a) => isPrivateAddress(a))) {
      return { ok: false, latency: Number(process.hrtime.bigint() - started) / 1e6,
        meta: { error: 'resolves to a private address' } };
    }
    return { ok: addrs.length > 0, latency: Number(process.hrtime.bigint() - started) / 1e6,
      meta: { answers: addrs.slice(0, 4) } };
  } catch (e) {
    return { ok: false, latency: Number(process.hrtime.bigint() - started) / 1e6,
      meta: { error: e.code || 'DNS_FAIL' } };
  }
}

async function checkTcp(check) {
  const [host, portStr] = check.target.split(':');
  const port = parseInt(portStr, 10) || 443;
  try { await assertPublicHost(host); }
  catch (e) { return { ok: false, latency: null, meta: { error: e.message.slice(0, 100) } }; }
  return new Promise((resolve) => {
    const started = process.hrtime.bigint();
    // `lookup` is the resolution the socket itself uses — checked in place.
    const sock = net.connect({ host, port, timeout: check.timeout_ms, lookup: guardedLookup() });
    const done = (ok, meta) => {
      sock.destroy();
      resolve({ ok, latency: Number(process.hrtime.bigint() - started) / 1e6, meta });
    };
    sock.on('connect', () => done(true, { port }));
    sock.on('timeout', () => done(false, { error: 'timeout' }));
    sock.on('error', (e) => done(false, { error: e.code || String(e.message).slice(0, 100) }));
  });
}

async function checkTraceroute(check) {
  const host = check.target.replace(/^https?:\/\//, '').split('/')[0];
  if (!isSafeTarget(host)) return { ok: false, latency: null, meta: { error: 'invalid target' } };
  let addr;
  try { addr = await probeAddress(host); }
  catch (e) { return { ok: false, latency: null, meta: { error: String(e.code || e.message).slice(0, 100) } }; }
  const { stdout, err } = await run('traceroute', ['-n', '-q', '1', '-w', '1', '-m', '20', addr.address], 30000);
  if (err && !stdout) return { ok: false, latency: null, meta: { error: 'traceroute failed' } };
  const hops = [];
  for (const line of stdout.split('\n').slice(1)) {
    const m = /^\s*(\d+)\s+([\d.a-fA-F:]+|\*)\s*(?:([\d.]+) ms)?/.exec(line);
    if (m) hops.push({ hop: +m[1], ip: m[2], ms: m[3] ? parseFloat(m[3]) : null });
  }
  const last = hops.filter((h) => h.ms != null).pop();
  return { ok: hops.length > 0 && !!last, latency: last ? last.ms : null, meta: { hops: hops.slice(0, 20) } };
}

const RUNNERS = { http: checkHttp, icmp: checkIcmp, dns: checkDns, tcp: checkTcp, traceroute: checkTraceroute };

// ---- recording + failure events --------------------------------------------

const getLocCity = q.prepare('SELECT city FROM synthetic_locations WHERE id = ?');

async function recordResult(checkId, locationId, { ok, latency, meta }, ts = now()) {
  await insResult.run(checkId, locationId, ts, ok ? 1 : 0, latency, meta ? JSON.stringify(meta).slice(0, 4000) : null);
  // certificate expiry is an event of its own — the site may still be up
  if (meta && Number.isFinite(meta.certDaysLeft) && meta.certDaysLeft <= 14) {
    const check = await getCheck.get(checkId);
    if (check) {
      const days = meta.certDaysLeft;
      await pipeline.ingestEvent({
        name: 'tls_cert_expiring', device: check.target.replace(/^https?:\/\//, '').split('/')[0],
        target: check.target, severity: days <= 3 ? 85 : days <= 7 ? 75 : 60,
        description: `tls_cert_expiring ${check.target} — certificate expires in ${days} day(s)`,
      }, 'synthetics', false, check.org_id);
    }
  }
  if (!ok) {
    // only raise an event after 2 consecutive failures to avoid flapping
    const recent = await lastFails.all(checkId, locationId);
    const consecutiveFails = recent.length >= 2 && recent[0].ok === 0 && recent[1].ok === 0;
    if (consecutiveFails) {
      const check = await getCheck.get(checkId);
      const loc = await getLocCity.get(locationId);
      if (check) {
        await pipeline.ingestEvent({
          name: 'synthetic_check_failed', device: `probe-${loc ? loc.city : locationId}`,
          target: check.target, severity: 70,
          description: `synthetic_check_failed ${check.type} ${check.target} from ${loc ? loc.city : 'probe'}`,
        }, 'synthetics', false, check.org_id);
      }
    }
  }
}

// ---- scheduler --------------------------------------------------------------

const lastRun = new Map(); // checkId -> ts
let running = false;

async function tick() {
  if (running) return;
  running = true;
  try {
    const t = now();
    for (const check of await getChecks.all()) {
      const last = lastRun.get(check.id) || 0;
      if (t - last < check.interval_s * 1000) continue;
      lastRun.set(check.id, t);
      const runner = RUNNERS[check.type];
      if (!runner) continue;
      const locId = await ensureLocalLocation(check.org_id);
      // Parenthesised on purpose: `!await f()` reads as `!Promise` if the await
      // is ever lost, which is always false — the guard would stop existing and
      // nothing in the type gate can see it.
      if (!(await runsOnLocation(check.id, locId))) continue; // assigned to other agents only
      runner(check)
        .then((res) => recordResult(check.id, locId, res))
        .catch((e) => recordResult(check.id, locId, { ok: false, latency: null, meta: { error: String(e.message).slice(0, 100) } }))
        // recordResult is awaited now, so its own failure would land here as an
        // unhandled rejection (which NODE_ENV=test turns into a non-zero exit).
        .catch((e) => console.error('synthetics record error', e && e.message));
    }
  } finally { running = false; }
}

// Run every enabled check for one org now (or all orgs if orgId omitted).
/**
 * Run ONE check on the org's local probe right now, for "create and see it".
 *
 * A new check that shows an empty row until the next scheduler tick reads as
 * "did that work?" — the question the screen exists to answer. Bounded by the
 * check's own timeout, so a create is never slower than the check it made.
 *
 * Returns null rather than throwing when there is nothing to run: an unknown or
 * foreign check, a type with no runner, or — the one worth knowing about — a
 * check the operator assigned to remote agents ONLY. There is no local result
 * to produce then, and inventing one from a probe the check does not run on
 * would be a measurement nobody asked for.
 */
async function runCheckOnce(checkId, orgId) {
  const check = await getCheck.get(checkId);
  if (!check || check.org_id !== orgId) return null;
  const runner = RUNNERS[check.type];
  if (!runner) return null;
  const locId = await ensureLocalLocation(check.org_id);
  if (!(await runsOnLocation(check.id, locId))) return null;
  lastRun.set(check.id, now());
  let res;
  try { res = await runner(check); }
  catch (e) { res = { ok: false, latency: null, meta: { error: String(e.message).slice(0, 200) } }; }
  await recordResult(check.id, locId, res);
  return res;
}

// How often one organization may ask for "run everything now" — through the
// console or through MCP, which is why the limiter lives here and not in a route.
const runAllLimiter = new RateLimiter({ perMinute: 4, burst: 2 });
const runAllAllowed = (orgId) => runAllLimiter.allow(String(orgId));

async function runAllNow(orgId = null) {
  const results = [];
  const checks = (await getChecks.all()).filter((c) => orgId == null || c.org_id === orgId);
  for (const check of checks) {
    lastRun.set(check.id, now());
    const runner = RUNNERS[check.type];
    if (!runner) continue;
    const locId = await ensureLocalLocation(check.org_id);
    if (!(await runsOnLocation(check.id, locId))) continue;
    try {
      const res = await runner(check);
      await recordResult(check.id, locId, res);
      results.push({ check_id: check.id, ...res });
    } catch (e) {
      await recordResult(check.id, locId, { ok: false, latency: null, meta: { error: e.message } });
      results.push({ check_id: check.id, ok: false });
    }
  }
  return results;
}

function start() {
  // Both are promises now, and an unhandled rejection is a non-zero exit under
  // NODE_ENV=test and a silently dead scheduler in production. Same shape as
  // engine/heartbeats.js.
  /* No argument: the default IS `DEFAULT_ORG_ID` (see the signature above). The
   * literal `1` that used to be here is the bug CLAUDE.md § Identity keys
   * describes — since organisations became uuids it matches no row, so this
   * created a `synthetic_locations` row belonging to NO organisation on every
   * boot. Invisible on SQLite, which stores whatever it is given; on Postgres it
   * is a hard `invalid input syntax for type uuid: "1"` and the scheduler never
   * starts. */
  ensureLocalLocation().catch((e) => console.error('synthetics local location', e && e.message));
  const iv = setInterval(() => {
    tick().catch((e) => console.error('synthetics tick error', e && e.message));
  }, 5000);
  iv.unref();
}

module.exports = {
  start, runAllNow, runAllAllowed, runCheckOnce, recordResult, RUNNERS, assertPublicHost, targetError,
  privateTargetLiteral,
  runnableLocationIds,
};
