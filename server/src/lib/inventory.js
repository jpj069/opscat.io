'use strict';
/* Host inventory: what is ON a box — open ports, OS, installed packages,
 * running services — as the agent (>= 0.6.0) reports it.
 *
 * One snapshot per agent (`agent_inventory`) and a change log derived from
 * consecutive snapshots (`agent_inventory_changes`). The three callers — the
 * agent ingest, the admin API and the MCP tools — all go through this module,
 * so there is one sanitiser, one diff and one reader.
 *
 * `null` means NOT KNOWN throughout: an agent without `ss` reports ports as
 * null, and that must never be diffed as "every port closed".
 */
const q = require('../db/shim');
const { now, isStr } = require('../util');

const MAX_PORTS = 500;
const MAX_SERVICES = 1000;
const MAX_PACKAGES = 8000;
const MAX_CHANGES_PER_SNAPSHOT = 1000;
// Ports from here up are the kernel's ephemeral range: outgoing-socket noise.
const EPHEMERAL_FROM = 32768;

const str = (v, max) => (isStr(v, max) ? v : null);

function cleanOs(raw) {
  if (!raw || typeof raw !== 'object') return null;
  return { id: str(raw.id, 100), versionId: str(raw.versionId, 100), name: str(raw.name, 200),
    kernel: str(raw.kernel, 200), arch: str(raw.arch, 50) };
}

function cleanPorts(raw) {
  if (!Array.isArray(raw)) return null;
  const out = new Map();
  for (const p of raw) {
    if (out.size >= MAX_PORTS) break;
    if (!p || typeof p !== 'object' || (p.proto !== 'tcp' && p.proto !== 'udp')) continue;
    if (!Number.isInteger(p.port) || p.port < 1 || p.port > 65535 || !isStr(p.addr, 64)) continue;
    const key = portKey(p);
    if (!out.has(key)) out.set(key, { proto: p.proto, addr: p.addr, port: p.port, process: str(p.process, 64) });
  }
  return [...out.values()];
}

function cleanServices(raw) {
  if (!Array.isArray(raw)) return null;
  return [...new Set(raw.filter((s) => isStr(s, 200)))].slice(0, MAX_SERVICES);
}

function cleanPackages(raw) {
  if (!Array.isArray(raw)) return null;
  const out = new Map();
  for (const p of raw) {
    if (out.size >= MAX_PACKAGES) break;
    if (!Array.isArray(p) || !isStr(p[0], 200) || !isStr(p[1], 200)) continue;
    if (!out.has(p[0])) out.set(p[0], p[1]);
  }
  return [...out.entries()];
}

const portKey = (p) => `${p.proto}/${p.addr}:${p.port}`;
const isLoopback = (addr) => addr === '::1' || addr.startsWith('127.');

/* Is this listener worth an EVENT (as opposed to a line in the change log)?
 * Only what another machine could reach, and not the ephemeral range — a
 * resolver's random UDP source port opening is not news. */
function alertable(p) {
  return !isLoopback(p.addr) && p.port < EPHEMERAL_FROM;
}

/* The difference between two snapshots, as change-log rows. Each part is
 * diffed only when BOTH sides are known — a part that is null on either side
 * (never reported, or the tool went missing) produces nothing. Pure. */
function diffInventory(prev, next) {
  const changes = [];
  if (prev.ports && next.ports) {
    const before = new Map(prev.ports.map((p) => [portKey(p), p]));
    const after = new Map(next.ports.map((p) => [portKey(p), p]));
    for (const [k, p] of after) if (!before.has(k)) changes.push({ kind: 'port_opened', name: k, new_value: p.process, port: p });
    for (const [k, p] of before) if (!after.has(k)) changes.push({ kind: 'port_closed', name: k, old_value: p.process, port: p });
  }
  if (prev.services && next.services) {
    const before = new Set(prev.services);
    const after = new Set(next.services);
    for (const s of after) if (!before.has(s)) changes.push({ kind: 'service_started', name: s });
    for (const s of before) if (!after.has(s)) changes.push({ kind: 'service_stopped', name: s });
  }
  if (prev.packages && next.packages) {
    const before = new Map(prev.packages);
    const after = new Map(next.packages);
    for (const [n, v] of after) {
      if (!before.has(n)) changes.push({ kind: 'package_added', name: n, new_value: v });
      else if (before.get(n) !== v) changes.push({ kind: 'package_changed', name: n, old_value: before.get(n), new_value: v });
    }
    for (const [n, v] of before) if (!after.has(n)) changes.push({ kind: 'package_removed', name: n, old_value: v });
  }
  if (prev.os && next.os) {
    const label = (o) => [o.name || o.id, o.kernel].filter(Boolean).join(' · ');
    if (prev.os.versionId !== next.os.versionId || prev.os.kernel !== next.os.kernel || prev.os.id !== next.os.id) {
      changes.push({ kind: 'os_changed', name: 'os', old_value: label(prev.os), new_value: label(next.os) });
    }
  }
  return changes.slice(0, MAX_CHANGES_PER_SNAPSHOT);
}

function parse(text) {
  if (!text) return null;
  try { return JSON.parse(text); } catch { return null; }
}

function fromRow(row) {
  if (!row) return null;
  return {
    ts: Number(row.ts),
    os: parse(row.os), ports: parse(row.ports), services: parse(row.services),
    packageManager: row.pkg_manager || null, packages: parse(row.packages),
    packagesHash: row.packages_hash || null,
    packageCount: row.package_count == null ? null : Number(row.package_count),
  };
}

async function get(agentId) {
  return fromRow(await q.prepare('SELECT * FROM agent_inventory WHERE agent_id = ?').get(agentId));
}

/* Store one report and return what changed.
 *
 * The package list is the one part an agent may leave out: it sends the hash
 * every time and the list only when the hash moved. So a report without a
 * list keeps the stored one IF the hash still matches; otherwise the stored
 * list is stale and `needPackages` asks for a fresh one.
 *
 * Read-then-write is one transaction, for the reason the container snapshot
 * gives: two reports of one agent that interleave would both diff against the
 * same predecessor and the change between them would never be logged. */
async function store(agentId, body) {
  const b = body || {};
  const next = {
    os: cleanOs(b.os), ports: cleanPorts(b.ports), services: cleanServices(b.services),
    packageManager: str(b.packageManager, 20), packagesHash: str(b.packagesHash, 128),
    packages: cleanPackages(b.packages),
  };
  const ts = now();
  let changes = [];
  let needPackages = false;
  let first = false;
  await q.withTx(async () => {
    const prev = await get(agentId);
    first = !prev;
    if (!next.packages) {
      if (prev && prev.packages && next.packagesHash && prev.packagesHash === next.packagesHash) {
        next.packages = prev.packages;                // unchanged — keep what we have
      } else if (next.packagesHash) {
        needPackages = true;                          // we hold nothing for this hash
        next.packages = prev ? prev.packages : null;  // keep the old list until the new one arrives…
        next.packagesHash = prev ? prev.packagesHash : null; // …under the hash it belongs to
      }
    }
    if (prev) changes = diffInventory(prev, next);
    await q.prepare(`INSERT INTO agent_inventory (agent_id, ts, os, ports, services, pkg_manager, packages,
        packages_hash, package_count) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(agent_id) DO UPDATE SET ts = excluded.ts, os = excluded.os, ports = excluded.ports,
        services = excluded.services, pkg_manager = excluded.pkg_manager, packages = excluded.packages,
        packages_hash = excluded.packages_hash, package_count = excluded.package_count`)
      .run(agentId, ts, next.os ? JSON.stringify(next.os) : null,
        next.ports ? JSON.stringify(next.ports) : null,
        next.services ? JSON.stringify(next.services) : null,
        next.packageManager, next.packages ? JSON.stringify(next.packages) : null,
        next.packagesHash, next.packages ? next.packages.length : null);
    const ins = q.prepare(`INSERT INTO agent_inventory_changes (agent_id, ts, kind, name, old_value, new_value)
      VALUES (?, ?, ?, ?, ?, ?)`);
    for (const c of changes) {
      await ins.run(agentId, ts, c.kind, c.name, c.old_value == null ? null : c.old_value,
        c.new_value == null ? null : c.new_value);
    }
  });
  return { changes, needPackages, first };
}

async function listChanges(agentId, sinceTs, limit) {
  return (await q.prepare(`SELECT ts, kind, name, old_value, new_value FROM agent_inventory_changes
    WHERE agent_id = ? AND ts >= ? ORDER BY ts DESC, id DESC LIMIT ?`).all(agentId, sinceTs, limit))
    .map((r) => ({ ts: Number(r.ts), kind: r.kind, name: r.name, oldValue: r.old_value, newValue: r.new_value }));
}

/* "What runs where": every agent of one org whose inventory has a package
 * matching `pkg` (substring, case-insensitive) and/or a listener on `port`.
 * The snapshots are JSON text, so this filters in the process — fine for the
 * hundreds of agents an org has, and it keeps the storage one row per agent. */
async function search(orgId, { pkg, port }, limit = 500) {
  const rows = await q.prepare(`SELECT a.id, a.name, i.ports, i.packages FROM agents a
    JOIN agent_inventory i ON i.agent_id = a.id WHERE a.org_id = ? ORDER BY a.name`).all(orgId);
  const needle = isStr(pkg, 200) ? pkg.toLowerCase() : null;
  const out = [];
  for (const r of rows) {
    if (needle) {
      for (const [name, version] of parse(r.packages) || []) {
        if (out.length >= limit) return out;
        if (name.toLowerCase().includes(needle)) {
          out.push({ agentId: Number(r.id), agent: r.name, kind: 'package', name, version });
        }
      }
    }
    if (Number.isInteger(port)) {
      for (const p of parse(r.ports) || []) {
        if (out.length >= limit) return out;
        if (p.port === port) {
          out.push({ agentId: Number(r.id), agent: r.name, kind: 'port', name: portKey(p), version: p.process || null });
        }
      }
    }
  }
  return out;
}

module.exports = { store, get, listChanges, search, diffInventory, alertable, portKey,
  cleanPorts, cleanPackages, cleanServices, cleanOs };
