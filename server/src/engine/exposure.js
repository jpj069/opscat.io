'use strict';
/* Outside-in port check: which of a host's listening ports answer from the
 * internet.
 *
 * The inventory (lib/inventory.js) says what LISTENS on a host. Whether a
 * listener is reachable is decided somewhere else — the host firewall, the
 * cloud firewall in front of it, or neither when a container runtime publishes
 * the port past both. So "node listens on 0.0.0.0:3011" is a question, not a
 * finding. This engine answers it the only way that is certain: it connects.
 *
 * ── What it connects to, and why that is safe to run unattended ───────────
 *
 * A check that opens TCP connections to addresses a customer supplies is a
 * port scanner anyone can aim. So neither the address nor the port is ever
 * taken on trust:
 *
 *   - the ADDRESS is one the agent was OBSERVED connecting from
 *     (agent_addresses, written from the request's source address — once per
 *     IP family, because a docker-published port is typically IPv4-only and a
 *     host that reaches us over IPv6 would otherwise never be tested on it);
 *   - it must be a public address (lib/ssrf.js), so a host cannot make this
 *     process probe its own compose network or cloud metadata;
 *   - the PORTS are only those the agent's own inventory lists as listening
 *     TCP sockets bound to that address or to a wildcard, below the ephemeral
 *     range, at most MAX_PORTS per host.
 *
 * What a host can therefore cause is a handful of connects, every few hours,
 * to the address it itself talks to us from.
 *
 * ── What "open" means ─────────────────────────────────────────────────────
 *
 * Reachable FROM THIS SERVER. A firewall that admits only named source
 * addresses shows as closed here and is open to those addresses — which is
 * the intended reading: this reports what the internet at large can reach.
 * UDP is not checked: a silent UDP port is indistinguishable from a filtered
 * one.
 */
const net = require('net');
const q = require('../db/shim');
const { now, isStr } = require('../util');
const { getOrgSetting } = require('../db');
const { isPrivateAddress } = require('../lib/ssrf');
const pipeline = require('./pipeline');

const CHECK_EVERY_MS = 6 * 3600 * 1000;      // per host
const ADDRESS_MAX_AGE_MS = 48 * 3600 * 1000; // an address not seen for two days is not this host's any more
const TICK_MS = 5 * 60 * 1000;
const HOSTS_PER_TICK = 5;
const MAX_PORTS = 64;
const CONNECT_TIMEOUT_MS = 3000;
const CONCURRENCY = 8;
const EPHEMERAL_FROM = 32768;
const DEFAULT_ALLOWED = [22, 80, 443];

// Same escape hatch as lib/ssrf.js, for the same two users: a self-hoster whose
// hosts really are on the LAN, and a hermetic harness that listens on loopback.
function privateTargetsAllowed() {
  if (process.env.OPSCAT_ALLOW_PRIVATE_TARGETS !== '1') return false;
  return require('../edition').isCommunity();
}

/* "22, 80,443" → [22, 80, 443]; anything that is not a port is dropped. */
function parsePorts(text) {
  if (!isStr(text, 2000)) return [];
  return [...new Set(String(text).split(',').map((s) => Number(s.trim()))
    .filter((n) => Number.isInteger(n) && n >= 1 && n <= 65535))].sort((a, b) => a - b);
}

/* The ports that MAY be reachable on a host: the org's list (default 22, 80,
 * 443 — an org that sets its own list replaces the default, including with an
 * empty one) plus the host's own additions. */
function allowedPorts(orgId, agentAllowed) {
  const orgSetting = getOrgSetting(orgId, 'exposure_allowed_ports', null);
  const org = orgSetting === null ? DEFAULT_ALLOWED : parsePorts(orgSetting);
  return new Set([...org, ...parsePorts(agentAllowed)]);
}

function enabledFor(orgId) {
  return getOrgSetting(orgId, 'exposure_checks', '1') !== '0';
}

const isWildcard = (addr) => addr === '*' || addr === '0.0.0.0' || addr === '::';

/* Which listeners to test on `ip`. A socket bound to `::` or `*` normally
 * accepts IPv4 too (bindv6only=0), so both wildcards count for both families;
 * `0.0.0.0` is IPv4 only. Pure. */
function candidatePorts(listeners, ip) {
  const v4 = net.isIPv4(ip);
  const out = new Map();
  for (const l of listeners || []) {
    if (!l || l.proto !== 'tcp' || !Number.isInteger(l.port) || l.port >= EPHEMERAL_FROM) continue;
    const hit = l.addr === ip || l.addr === '*' || l.addr === '::' || (v4 && l.addr === '0.0.0.0');
    if (!hit) continue;
    if (!out.has(l.port)) out.set(l.port, l.process || null);
    if (out.size >= MAX_PORTS) break;
  }
  return out;
}

function connects(ip, port, timeoutMs = CONNECT_TIMEOUT_MS) {
  return new Promise((resolve) => {
    const sock = net.connect({ host: ip, port, family: net.isIPv6(ip) ? 6 : 4 });
    let done = false;
    const finish = (open) => { if (done) return; done = true; sock.destroy(); resolve(open); };
    sock.setTimeout(timeoutMs);
    sock.once('connect', () => finish(true));
    sock.once('timeout', () => finish(false));
    sock.once('error', () => finish(false));
  });
}

async function mapLimit(items, limit, fn) {
  const out = new Array(items.length);
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (next < items.length) { const i = next++; out[i] = await fn(items[i]); }
  }));
  return out;
}

/* Services that have no business facing the internet, whoever runs them: they
 * hold the data, or hand out the machine, and several answer without a password
 * by default. Open, they are critical (85) rather than "somebody should look"
 * (65) — and that is what the starter alert rule mails about
 * (lib/starter-rules.js). By port number, because the process name is what the
 * host calls it (`docker-proxy`) and says nothing about what is behind it. */
const DANGEROUS_PORTS = new Map([
  [23, 'Telnet'], [445, 'SMB file sharing'], [1433, 'SQL Server'], [1521, 'Oracle'],
  [2375, 'Docker API'], [2379, 'etcd'], [3306, 'MySQL'], [3389, 'Remote Desktop'], [5432, 'PostgreSQL'],
  [5900, 'VNC'], [5984, 'CouchDB'], [6379, 'Redis'], [8123, 'ClickHouse'], [9042, 'Cassandra'],
  [9200, 'Elasticsearch'], [9300, 'Elasticsearch'], [10250, 'Kubernetes kubelet'], [11211, 'Memcached'],
  [27017, 'MongoDB'], [27018, 'MongoDB'], [27019, 'MongoDB'],
]);

/* Check one host and store the result. Returns the rows written, or null when
 * there was nothing to check (no usable address, or no inventory yet). */
async function checkAgent(agent) {
  const inv = await q.prepare('SELECT ports FROM agent_inventory WHERE agent_id = ?').get(agent.id);
  let listeners = null;
  try { listeners = inv && inv.ports ? JSON.parse(inv.ports) : null; } catch { listeners = null; }
  const t = now();
  // Stamp first: a host that makes the check throw must not be retried every tick.
  await q.prepare('UPDATE agent_inventory SET exposure_checked_at = ? WHERE agent_id = ?').run(t, agent.id);
  if (!Array.isArray(listeners)) return null;      // ports not known — nothing to conclude

  const addrs = (await q.prepare('SELECT ip FROM agent_addresses WHERE agent_id = ? AND seen_at >= ?')
    .all(agent.id, t - ADDRESS_MAX_AGE_MS)).map((r) => r.ip)
    .filter((ip) => net.isIP(ip) && (privateTargetsAllowed() || !isPrivateAddress(ip)));
  if (!addrs.length) return null;

  const jobs = [];
  const processOf = new Map();
  for (const ip of addrs) {
    for (const [port, proc] of candidatePorts(listeners, ip)) {
      jobs.push({ ip, port });
      if (!processOf.has(port)) processOf.set(port, proc);
    }
  }
  const results = await mapLimit(jobs, CONCURRENCY, async (j) => ({ ...j, open: await connects(j.ip, j.port) }));
  const byPort = new Map();
  for (const r of results) {
    const cur = byPort.get(r.port) || { open: false, on: [] };
    if (r.open) { cur.open = true; cur.on.push(r.ip); }
    byPort.set(r.port, cur);
  }

  const rows = [];
  await q.withTx(async () => {
    const prev = new Map((await q.prepare('SELECT port, first_open_at FROM agent_port_exposure WHERE agent_id = ?')
      .all(agent.id)).map((r) => [Number(r.port), r.first_open_at == null ? null : Number(r.first_open_at)]));
    await q.prepare('DELETE FROM agent_port_exposure WHERE agent_id = ?').run(agent.id);
    const ins = q.prepare(`INSERT INTO agent_port_exposure (agent_id, port, open, open_on, process, checked_at, first_open_at)
      VALUES (?, ?, ?, ?, ?, ?, ?)`);
    for (const [port, r] of byPort) {
      const firstOpen = r.open ? (prev.get(port) || t) : null;
      await ins.run(agent.id, port, r.open ? 1 : 0, r.open ? JSON.stringify(r.on) : null,
        processOf.get(port) || null, t, firstOpen);
      rows.push({ port, open: r.open, openOn: r.on, process: processOf.get(port) || null });
    }
  });

  // Outside the transaction: ingestEvent fans out to the alert channels.
  const allowed = allowedPorts(agent.org_id, agent.exposure_allowed_ports);
  for (const r of rows) {
    if (!r.open || allowed.has(r.port)) continue;
    const service = DANGEROUS_PORTS.get(r.port);
    await pipeline.ingestEvent({
      name: 'host_port_exposed', device: agent.name, target: `tcp/${r.port}`, severity: service ? 85 : 65,
      description: `host_port_exposed tcp ${r.port}${r.process ? ` (${r.process})` : ''} on ${agent.name} `
        + 'is reachable from the internet and is not on the allowed list'
        + (service ? ` — port ${r.port} is normally ${service}, which should never be open to everyone` : ''),
    }, 'agents', false, agent.org_id);
  }
  return rows;
}

/* Hosts whose check is due: an inventory with known ports, an address seen
 * recently, and no check within CHECK_EVERY_MS. Oldest first. */
async function dueAgents(limit) {
  const t = now();
  return q.prepare(`SELECT a.id, a.org_id, a.name, a.exposure_allowed_ports FROM agents a
    JOIN agent_inventory i ON i.agent_id = a.id
    WHERE a.active = 1 AND i.ports IS NOT NULL
      AND (i.exposure_checked_at IS NULL OR i.exposure_checked_at < ?)
      AND EXISTS (SELECT 1 FROM agent_addresses d WHERE d.agent_id = a.id AND d.seen_at >= ?)
    ORDER BY COALESCE(i.exposure_checked_at, 0), a.id LIMIT ?`)
    .all(t - CHECK_EVERY_MS, t - ADDRESS_MAX_AGE_MS, limit);
}

let running = false;
async function tick() {
  if (running) return;                 // a slow sweep must not overlap the next one
  running = true;
  try {
    for (const agent of await dueAgents(HOSTS_PER_TICK)) {
      if (!enabledFor(agent.org_id)) {
        // Stamped so a disabled org's hosts do not head the queue forever.
        await q.prepare('UPDATE agent_inventory SET exposure_checked_at = ? WHERE agent_id = ?').run(now(), agent.id);
        continue;
      }
      try { await checkAgent(agent); } catch (e) { console.error('exposure check error', agent.id, e.message); }
    }
  } finally { running = false; }
}

function start() {
  const iv = setInterval(() => {
    tick().catch((e) => console.error('exposure sweep error', e.message));
  }, TICK_MS);
  iv.unref();
}

/* The read side: every checked port of an org's hosts, with whether it is on
 * the allowed list. `onlyOpen` drops the closed ones. */
async function listForOrg(orgId, { onlyOpen = true } = {}) {
  const rows = await q.prepare(`SELECT a.id, a.name, a.exposure_allowed_ports, e.port, e.open, e.open_on,
      e.process, e.checked_at, e.first_open_at
    FROM agent_port_exposure e JOIN agents a ON a.id = e.agent_id
    WHERE a.org_id = ? ORDER BY a.name, e.port`).all(orgId);
  const out = [];
  for (const r of rows) {
    const open = Number(r.open) === 1;
    if (onlyOpen && !open) continue;
    let on = [];
    try { on = r.open_on ? JSON.parse(r.open_on) : []; } catch { on = []; }
    out.push({
      agentId: Number(r.id), agent: r.name, port: Number(r.port), process: r.process || null,
      open, openOn: on, allowed: allowedPorts(orgId, r.exposure_allowed_ports).has(Number(r.port)),
      checkedAt: Number(r.checked_at), firstOpenAt: r.first_open_at == null ? null : Number(r.first_open_at),
    });
  }
  return out;
}

module.exports = { start, tick, checkAgent, dueAgents, listForOrg, candidatePorts, parsePorts, allowedPorts,
  enabledFor, privateTargetsAllowed, DEFAULT_ALLOWED };
