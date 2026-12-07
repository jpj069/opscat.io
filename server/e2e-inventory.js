'use strict';
/* Host inventory: open ports, OS, packages, services — and what changed.
 *
 * ── Why this harness exists ──────────────────────────────────────────────
 *
 * The inventory answers "what is on this box", and its failure mode is being
 * confidently wrong in either direction: an alert for a port that did not
 * open, or silence about one that did. Both come from the same place — how a
 * snapshot is compared with the one before it — so that comparison is checked
 * here against the real server, including the cases that look like a change
 * and are not:
 *
 *   - the FIRST report is a baseline, not forty "port opened" events,
 *   - a part reported as null (the host has no `ss`) is NOT KNOWN, and must
 *     never be diffed as "everything closed",
 *   - the package list travels only when its hash moved, so a report WITHOUT
 *     it must not read as "all packages removed",
 *   - loopback and ephemeral listeners are change-log lines, not events,
 *   - one org never sees another org's hosts.
 *
 * The agent's own collectors are exercised too: `--dry-run --inventory` runs
 * the real code on this machine.
 *
 * Hermetic: throwaway database, own port, no network.
 *   cd server && node e2e-inventory.js
 */
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const { chk, report, onExit, die } = require('./e2e-lib').harness();

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'opscat-inventory-'));
process.env.OPSCAT_DATA_DIR = tmp;
onExit(() => fs.rmSync(tmp, { recursive: true, force: true }));
process.env.OPSCAT_SECRET = 'e2e-inventory-secret';
process.env.PORT = '3177';
process.env.OPSCAT_BASE_URL = 'http://127.0.0.1:3177';
process.env.OPSCAT_ADMIN_EMAIL = 'seed-admin@e2e.test';
process.env.OPSCAT_ADMIN_PASSWORD = 'seed-admin-password-1';

require('./src/index.js');

const q = require('./src/db/shim');
const { now, DEFAULT_ORG_ID } = require('./src/util');
const inventory = require('./src/lib/inventory');

const BASE = 'http://127.0.0.1:3177';
const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');

async function waitForServer() {
  for (let i = 0; i < 50; i++) {
    try { if ((await fetch(`${BASE}/api/health`)).ok) return true; } catch { /* not yet */ }
    await new Promise((r) => setTimeout(r, 100));
  }
  return false;
}

async function login() {
  for (let i = 0; i < 40; i++) {
    const r = await fetch(`${BASE}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'seed-admin@e2e.test', password: 'seed-admin-password-1' }),
    });
    if (r.status === 429) { await new Promise((res) => setTimeout(res, 1000)); continue; }
    return (r.headers.get('set-cookie') || '').split(';')[0];
  }
  throw new Error('login stayed rate-limited');
}

async function newAgent(name, orgId = DEFAULT_ORG_ID) {
  const token = `oca_${crypto.randomBytes(24).toString('hex')}`;
  const id = await q.prepare(`INSERT INTO agents (org_id, name, token_hash, active, created_at)
    VALUES (?, ?, ?, 1, ?)`).insert(orgId, name, sha256(token), now());
  return { id, name, token };
}

async function post(agent, body) {
  const r = await fetch(`${BASE}/v1/agents/inventory`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${agent.token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  return { status: r.status, j: await r.json().catch(() => null) };
}

const events = (agent) => q.prepare(`SELECT name, target, description FROM events
  WHERE org_id = ? AND device = ? AND name LIKE 'host_port_%' ORDER BY id`).all(DEFAULT_ORG_ID, agent.name);
const changes = async (agent) => (await inventory.listChanges(agent.id, 0, 1000))
  .map((c) => `${c.kind}:${c.name}`).sort();

const OS = { id: 'ubuntu', versionId: '24.04', name: 'Ubuntu 24.04.1 LTS', kernel: '6.8.0-41', arch: 'x64' };
const PORTS = [
  { proto: 'tcp', addr: '0.0.0.0', port: 22, process: 'sshd' },
  { proto: 'tcp', addr: '0.0.0.0', port: 443, process: 'nginx' },
  { proto: 'tcp', addr: '127.0.0.1', port: 5432, process: 'postgres' },
];
const PKGS = [['bash', '5.2.21-2ubuntu4'], ['nginx', '1.24.0-2ubuntu7'], ['openssl', '3.0.13-0ubuntu3.1']];
const base = (over = {}) => ({ os: OS, ports: PORTS, services: ['nginx', 'ssh'], packageManager: 'dpkg',
  packagesHash: 'h1', packages: PKGS, ...over });

async function main() {
  if (!(await waitForServer())) throw new Error('server did not come up');

  // ── 1. the real agent's collectors ───────────────────────────────────────
  const agentFile = path.join(__dirname, '..', 'agent', 'opscat-agent.js');
  const dry = JSON.parse(execFileSync(process.execPath, [agentFile, '--dry-run', '--inventory'],
    { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 }));
  chk('agent --dry-run --inventory reports the OS', dry.os && typeof dry.os.kernel === 'string' && !!dry.os.arch);
  chk('ports are a list or null (not known) — never something else', dry.ports === null || Array.isArray(dry.ports));
  chk('this very server is among the listeners the agent sees',
    dry.ports === null || dry.ports.some((p) => p.proto === 'tcp' && p.port === 3177), JSON.stringify(dry.ports));
  chk('every listener has proto, addr and a real port', (dry.ports || []).every((p) =>
    (p.proto === 'tcp' || p.proto === 'udp') && typeof p.addr === 'string' && p.addr && p.port >= 1 && p.port <= 65535));
  chk('packages are null or { manager, hash, list of [name, version] }', dry.packages === null
    || (typeof dry.packages.manager === 'string' && /^[0-9a-f]{64}$/.test(dry.packages.hash)
      && Array.isArray(dry.packages.list) && dry.packages.list.every((p) => p.length === 2 && p[0] && p[1])));
  chk('services are a list or null', dry.services === null || Array.isArray(dry.services));
  const metricsDry = JSON.parse(execFileSync(process.execPath, [agentFile, '--dry-run'], { encoding: 'utf8' }));
  chk('plain --dry-run still prints the metrics', typeof metricsDry.cpuPct === 'number' && !('ports' in metricsDry));

  // ── 2. the first report is a baseline ────────────────────────────────────
  const a = await newAgent('inv-a');
  const first = await post(a, base());
  chk('the first report is stored', first.status === 200 && first.j.ok === true && first.j.needPackages === false,
    JSON.stringify(first));
  chk('…and raises nothing: three open ports are the baseline, not three events', (await events(a)).length === 0);
  chk('…and logs no change', (await changes(a)).length === 0);
  const inv1 = await inventory.get(a.id);
  chk('the snapshot holds what was sent', inv1.ports.length === 3 && inv1.packages.length === 3
    && inv1.packageCount === 3 && inv1.os.versionId === '24.04' && inv1.services.length === 2);

  // ── 3. a port opens, one closes ──────────────────────────────────────────
  const second = await post(a, base({
    packages: undefined,                                  // hash unchanged → list not sent
    ports: [PORTS[0], PORTS[2],                           // 443 gone
      { proto: 'tcp', addr: '0.0.0.0', port: 8080, process: 'node' },       // reachable → event
      { proto: 'tcp', addr: '127.0.0.1', port: 9000, process: 'debug' },    // loopback → log only
      { proto: 'udp', addr: '0.0.0.0', port: 53847, process: null }],       // ephemeral → log only
  }));
  chk('a report without the package list is accepted when the hash is unchanged',
    second.status === 200 && second.j.needPackages === false, JSON.stringify(second));
  const ev = await events(a);
  chk('a newly reachable listener raises host_port_opened, naming port and process',
    ev.some((e) => e.name === 'host_port_opened' && e.target === 'tcp/0.0.0.0:8080' && /node/.test(e.description)),
    JSON.stringify(ev));
  chk('a listener that disappeared raises host_port_closed',
    ev.some((e) => e.name === 'host_port_closed' && e.target === 'tcp/0.0.0.0:443'), JSON.stringify(ev));
  chk('loopback and ephemeral listeners raise no event', ev.length === 2, JSON.stringify(ev));
  const log2 = await changes(a);
  chk('…but all four port changes are in the change log',
    ['port_closed:tcp/0.0.0.0:443', 'port_opened:tcp/0.0.0.0:8080', 'port_opened:tcp/127.0.0.1:9000',
      'port_opened:udp/0.0.0.0:53847'].every((c) => log2.includes(c)), JSON.stringify(log2));
  chk('the omitted package list did NOT read as "every package removed"',
    !log2.some((c) => c.startsWith('package_')) && (await inventory.get(a.id)).packages.length === 3);

  // ── 4. packages, services and the OS change ──────────────────────────────
  const before = (await changes(a)).length;
  await post(a, base({
    ports: (await inventory.get(a.id)).ports,
    os: { ...OS, kernel: '6.8.0-45' },
    services: ['nginx', 'cron'],
    packagesHash: 'h2',
    packages: [['bash', '5.2.21-2ubuntu4'], ['openssl', '3.0.13-0ubuntu3.4'], ['curl', '8.5.0-2ubuntu10']],
  }));
  const log3 = await inventory.listChanges(a.id, 0, 1000);
  const has = (kind, name) => log3.find((c) => c.kind === kind && c.name === name);
  chk('an upgraded package is logged with both versions',
    has('package_changed', 'openssl') && has('package_changed', 'openssl').oldValue === '3.0.13-0ubuntu3.1'
    && has('package_changed', 'openssl').newValue === '3.0.13-0ubuntu3.4');
  chk('an installed and a removed package are logged', !!has('package_added', 'curl') && !!has('package_removed', 'nginx'));
  chk('an unchanged package is not', !log3.some((c) => c.name === 'bash'));
  chk('a started and a stopped service are logged', !!has('service_started', 'cron') && !!has('service_stopped', 'ssh'));
  chk('a new kernel is logged as an OS change', !!has('os_changed', 'os') && /6\.8\.0-45/.test(has('os_changed', 'os').newValue));
  chk('exactly those six changes', log3.length === before + 6, `${log3.length} vs ${before} + 6`);
  chk('software and service changes raise no event', (await events(a)).length === 2);

  // ── 5. "not known" is not "nothing" ──────────────────────────────────────
  const b = await newAgent('inv-b');
  await post(b, base());
  await post(b, base({ ports: null, services: null, packages: undefined }));   // the host lost `ss`/systemctl
  chk('ports reported as null raise no "closed" event', (await events(b)).length === 0);
  chk('…and log no change', (await changes(b)).length === 0);
  chk('the snapshot says not known, not empty', (await inventory.get(b.id)).ports === null);
  await post(b, base());                                                        // it is back
  chk('known again after not-known is a new baseline, not three "opened" events', (await events(b)).length === 0);

  // ── 6. the package-list handshake ────────────────────────────────────────
  const c = await newAgent('inv-c');
  const noList = await post(c, base({ packages: undefined }));
  chk('a first report without the list is asked for it', noList.status === 200 && noList.j.needPackages === true);
  chk('…and stores no package list meanwhile', (await inventory.get(c.id)).packages === null);
  await post(c, base());
  const moved = await post(c, base({ packagesHash: 'h9', packages: undefined }));
  chk('a new hash without the list is asked for it too', moved.j.needPackages === true);
  chk('…and keeps the list it has, under the hash it belongs to',
    (await inventory.get(c.id)).packages.length === 3 && (await inventory.get(c.id)).packagesHash === 'h1');
  chk('…without logging phantom package changes', !(await changes(c)).some((x) => x.startsWith('package_')));

  // ── 7. junk is dropped, never a 400 ──────────────────────────────────────
  const d = await newAgent('inv-d');
  const junk = await post(d, {
    os: 'linux', services: [1, null, 'ok', 'ok'], packageManager: 7,
    ports: [null, { proto: 'sctp', addr: 'x', port: 1 }, { proto: 'tcp', addr: '0.0.0.0', port: 0 },
      { proto: 'tcp', addr: '0.0.0.0', port: 70000 }, { proto: 'tcp', addr: '0.0.0.0', port: 80, process: 9 },
      { proto: 'tcp', addr: '0.0.0.0', port: 80 }],
    packages: [['a'], 'b', ['c', 1], ['good', '1.0'], ['good', '2.0']],
  });
  chk('a junk report is accepted', junk.status === 200, JSON.stringify(junk));
  const invD = await inventory.get(d.id);
  chk('only well-formed, unique entries survive', invD.os === null && invD.ports.length === 1 && invD.ports[0].port === 80
    && invD.ports[0].process === null && invD.services.length === 1 && invD.packages.length === 1
    && invD.packages[0][1] === '1.0', JSON.stringify(invD));
  chk('an empty body is accepted', (await post(d, {})).status === 200);
  const noAuth = await fetch(`${BASE}/v1/agents/inventory`, { method: 'POST',
    headers: { 'Content-Type': 'application/json' }, body: '{}' });
  chk('no agent token, no inventory', noAuth.status === 401, `status ${noAuth.status}`);

  // ── 8. the read side, and the org boundary ───────────────────────────────
  const cookie = await login();
  const get = async (p) => {
    const r = await fetch(BASE + p, { headers: { cookie } });
    return { status: r.status, j: await r.json().catch(() => null) };
  };
  const one = await get(`/api/admin/agents/${a.id}/inventory`);
  chk('GET …/inventory returns the snapshot', one.status === 200 && one.j.inventory.os.kernel === '6.8.0-45'
    && one.j.inventory.packageCount === 3 && one.j.inventory.packages.length === 3);
  const filtered = await get(`/api/admin/agents/${a.id}/inventory?q=SSL`);
  chk('?q= filters the packages, case-insensitively',
    filtered.j.inventory.packages.length === 1 && filtered.j.inventory.packages[0].name === 'openssl');
  const never = await newAgent('inv-never');
  chk('an agent that never reported has inventory: null',
    (await get(`/api/admin/agents/${never.id}/inventory`)).j.inventory === null);
  const chg = await get(`/api/admin/agents/${a.id}/inventory/changes?days=1`);
  chk('GET …/inventory/changes returns the log, newest first',
    chg.status === 200 && chg.j.length === log3.length && chg.j[0].ts >= chg.j[chg.j.length - 1].ts);
  const where = await get('/api/admin/inventory/search?package=openssl');
  chk('search by package names every host and its version',
    where.status === 200 && where.j.matches.some((m) => m.agent === 'inv-a' && m.version === '3.0.13-0ubuntu3.4')
    && where.j.matches.some((m) => m.agent === 'inv-b' && m.version === '3.0.13-0ubuntu3.1'), JSON.stringify(where.j));
  const byPort = await get('/api/admin/inventory/search?port=8080');
  chk('search by port names the host and the process',
    byPort.j.matches.length === 1 && byPort.j.matches[0].agent === 'inv-a' && byPort.j.matches[0].version === 'node',
    JSON.stringify(byPort.j));
  const neither = await get('/api/admin/inventory/search');
  chk('a search with neither is empty, not everything', neither.status === 200 && neither.j.matches.length === 0);
  chk('a non-numeric agent id is refused', (await get('/api/admin/agents/abc/inventory')).status >= 400);

  const otherOrg = crypto.randomUUID();
  await q.prepare(`INSERT INTO organizations (id, name, slug, plan, status, created_at)
    VALUES (?, 'Other', ?, 'free', 'active', ?)`).run(otherOrg, `other-${Date.now()}`, now());
  const foreign = await newAgent('inv-foreign', otherOrg);
  await post(foreign, base({ packages: [['openssl', '9.9.9-secret']] }));
  chk("another org's host is a 404", (await get(`/api/admin/agents/${foreign.id}/inventory`)).status === 404
    && (await get(`/api/admin/agents/${foreign.id}/inventory/changes`)).status === 404);
  const where2 = await get('/api/admin/inventory/search?package=openssl');
  chk("…and its software is not in this org's search", !where2.j.matches.some((m) => m.version === '9.9.9-secret'),
    JSON.stringify(where2.j));
  chk('…while its own org finds it', (await inventory.search(otherOrg, { pkg: 'openssl' })).length === 1);

  report();
}

main().catch(die);
