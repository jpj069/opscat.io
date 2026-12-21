'use strict';
/* The outside-in port check: which listening ports answer from the internet.
 *
 * ── Why this harness exists ──────────────────────────────────────────────
 *
 * engine/exposure.js opens TCP connections to addresses that come, in the end,
 * from a customer's host. Two things can go wrong and they pull in opposite
 * directions:
 *
 *   - it can MISS an exposed port (the whole point of the feature), or raise
 *     one that is not exposed;
 *   - it can be AIMED: made to connect somewhere the host does not own, or
 *     into this server's own network.
 *
 * So the harness checks the finding against real sockets — two listeners that
 * are really open and one port that really is not — and checks every door the
 * target could come in through: the address is the request's source address
 * and nothing from the body, a private address is refused unless the CE escape
 * hatch is on, only ports the inventory lists are touched, UDP and ephemeral
 * ports never, a disabled org is not checked, and a host is not re-checked
 * before its interval.
 *
 * Hermetic: throwaway database, own port, loopback listeners only.
 *   cd server && node e2e-exposure.js
 */
const crypto = require('crypto');
const fs = require('fs');
const net = require('net');
const os = require('os');
const path = require('path');

const { chk, report, onExit, die } = require('./e2e-lib').harness();

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'opscat-exposure-'));
process.env.OPSCAT_DATA_DIR = tmp;
onExit(() => fs.rmSync(tmp, { recursive: true, force: true }));
process.env.OPSCAT_SECRET = 'e2e-exposure-secret';
process.env.PORT = '3181';
process.env.OPSCAT_BASE_URL = 'http://127.0.0.1:3181';
process.env.OPSCAT_EDITION = 'community';
// The listeners are on loopback, which the engine refuses as a private address
// — the guard working. The CE escape hatch lets the harness through; section 6
// turns it off again and checks the refusal.
process.env.OPSCAT_ALLOW_PRIVATE_TARGETS = '1';
process.env.OPSCAT_ADMIN_EMAIL = 'seed-admin@e2e.test';
process.env.OPSCAT_ADMIN_PASSWORD = 'seed-admin-password-1';

require('./src/index.js');

const q = require('./src/db/shim');
const { now, DEFAULT_ORG_ID } = require('./src/util');
const { setOrgSetting } = require('./src/db');
const exposure = require('./src/engine/exposure');

const BASE = 'http://127.0.0.1:3181';
const OPEN_A = 3183;   // really listening, NOT allowed  → the finding
const OPEN_B = 3185;   // really listening, allowed
const CLOSED = 3187;   // the inventory claims it; nothing listens
const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');

let connections = 0;
function listen(port) {
  return new Promise((resolve) => {
    const srv = net.createServer((sock) => { connections += 1; sock.destroy(); });
    srv.listen(port, '127.0.0.1', () => resolve(srv));
    onExit(() => srv.close());
  });
}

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
    const j = await r.json().catch(() => null);
    return { cookie: (r.headers.get('set-cookie') || '').split(';')[0], csrf: j && j.csrf };
  }
  throw new Error('login stayed rate-limited');
}

async function newAgent(name, orgId = DEFAULT_ORG_ID) {
  const token = `oca_${crypto.randomBytes(24).toString('hex')}`;
  const id = await q.prepare(`INSERT INTO agents (org_id, name, token_hash, active, created_at)
    VALUES (?, ?, ?, 1, ?)`).insert(orgId, name, sha256(token), now());
  return { id, name, token, org_id: orgId, exposure_allowed_ports: null };
}

async function agentPost(agent, p, body) {
  const r = await fetch(BASE + p, {
    method: 'POST',
    headers: { Authorization: `Bearer ${agent.token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  return { status: r.status, j: await r.json().catch(() => null) };
}

const LISTENERS = [
  { proto: 'tcp', addr: '0.0.0.0', port: OPEN_A, process: 'api' },
  { proto: 'tcp', addr: '::', port: OPEN_B, process: 'web' },
  { proto: 'tcp', addr: '0.0.0.0', port: CLOSED, process: 'ghost' },
  { proto: 'tcp', addr: '10.1.2.3', port: 3191, process: 'internal' },     // bound to another address
  { proto: 'udp', addr: '0.0.0.0', port: OPEN_A, process: 'dns' },         // UDP is never checked
  { proto: 'tcp', addr: '0.0.0.0', port: 40000, process: 'ephemeral' },    // ephemeral range
];

const events = (agent) => q.prepare(`SELECT target, description FROM events
  WHERE org_id = ? AND device = ? AND name = 'host_port_exposed' ORDER BY id`).all(agent.org_id, agent.name);
const rowsOf = async (agent) => (await q.prepare('SELECT port, open, open_on, process FROM agent_port_exposure WHERE agent_id = ? ORDER BY port')
  .all(agent.id)).map((r) => ({ port: Number(r.port), open: Number(r.open) === 1, on: r.open_on, process: r.process }));
const makeDue = (agent) => q.prepare('UPDATE agent_inventory SET exposure_checked_at = NULL WHERE agent_id = ?').run(agent.id);

async function main() {
  if (!(await waitForServer())) throw new Error('server did not come up');
  await listen(OPEN_A);
  await listen(OPEN_B);

  // ── 1. the pure parts ────────────────────────────────────────────────────
  const v4 = exposure.candidatePorts(LISTENERS, '127.0.0.1');
  chk('IPv4 candidates: wildcard TCP listeners below the ephemeral range, nothing else',
    [...v4.keys()].sort().join() === [OPEN_A, OPEN_B, CLOSED].sort().join(), JSON.stringify([...v4.keys()]));
  const v6 = exposure.candidatePorts(LISTENERS, '2001:db8::1');
  chk('a socket on :: counts for both families, one on 0.0.0.0 only for IPv4',
    [...v6.keys()].join() === String(OPEN_B), JSON.stringify([...v6.keys()]));
  chk('a listener bound to exactly that address counts',
    exposure.candidatePorts(LISTENERS, '10.1.2.3').has(3191));
  chk('parsePorts keeps ports and drops the rest',
    exposure.parsePorts(' 443, 22,abc,0,70000,22 ').join() === '22,443');

  // ── 2. the address is OBSERVED, never taken from the body ────────────────
  const a = await newAgent('exp-a');
  const ping = await agentPost(a, '/v1/agents/address', { ip: '8.8.8.8', family: 6, address: '1.1.1.1' });
  chk('the address ping is accepted and names the family it arrived over',
    ping.status === 200 && ping.j.ok === true && ping.j.family === 4, JSON.stringify(ping));
  const addr = await q.prepare('SELECT family, ip FROM agent_addresses WHERE agent_id = ?').all(a.id);
  chk('what is stored is the source address of the request — nothing the body claimed',
    addr.length === 1 && Number(addr[0].family) === 4 && addr[0].ip === '127.0.0.1', JSON.stringify(addr));
  chk('no agent token, no address', (await fetch(`${BASE}/v1/agents/address`, { method: 'POST',
    headers: { 'Content-Type': 'application/json' }, body: '{}' })).status === 401);

  // ── 3. the check, against real sockets ───────────────────────────────────
  await setOrgSetting(DEFAULT_ORG_ID, 'exposure_allowed_ports', String(OPEN_B));
  await agentPost(a, '/v1/agents/inventory', { ports: LISTENERS });
  chk('a host with an inventory and a fresh address is due', (await exposure.dueAgents(10)).some((x) => Number(x.id) === Number(a.id)));
  connections = 0;
  await exposure.tick();
  const rows = await rowsOf(a);
  chk('exactly the three candidate ports were checked', rows.map((r) => r.port).join() === [OPEN_A, OPEN_B, CLOSED].join(),
    JSON.stringify(rows));
  chk('the two listening ports are open, the claimed-but-dead one is closed',
    rows[0].open && rows[1].open && !rows[2].open, JSON.stringify(rows));
  chk('an open port records where it answered and what owns it',
    rows[0].on === JSON.stringify(['127.0.0.1']) && rows[0].process === 'api');
  chk('only the two real listeners saw a connection — UDP, ephemeral and foreign-address ports were not touched',
    connections === 2, `connections ${connections}`);
  const ev = await events(a);
  chk('the open port that is NOT allowed raises host_port_exposed, naming port and process',
    ev.length === 1 && ev[0].target === `tcp/${OPEN_A}` && /api/.test(ev[0].description), JSON.stringify(ev));

  // The same finding on a port a database lives on is critical, whatever the
  // process is called (here, as on a container host, not by the database's name).
  const DB_PORT = 27017;
  await listen(DB_PORT);
  const db = await newAgent('exp-db');
  await agentPost(db, '/v1/agents/address', {});
  await agentPost(db, '/v1/agents/inventory', { ports: [
    { proto: 'tcp', addr: '0.0.0.0', port: DB_PORT, process: 'docker-proxy' }] });
  await exposure.tick();
  const sev = async (agent) => Number((await q.prepare("SELECT severity FROM events WHERE device = ? AND name = 'host_port_exposed'")
    .get(agent.name)).severity);
  chk('an open database port is critical and says which service it is, any other open port is not',
    await sev(db) === 85 && /MongoDB/.test((await events(db))[0].description) && await sev(a) === 65
    && !/never be open/.test(ev[0].description), `${await sev(db)} ${await sev(a)}`);
  await q.prepare('DELETE FROM agents WHERE id = ?').run(db.id);      // the counts below are about exp-a

  // ── 4. not before its interval ───────────────────────────────────────────
  connections = 0;
  await exposure.tick();
  chk('a host checked a moment ago is not checked again', connections === 0, `connections ${connections}`);

  // ── 5. the read side and the allow lists ─────────────────────────────────
  const sess = await login();
  const get = async (p) => {
    const r = await fetch(BASE + p, { headers: { cookie: sess.cookie } });
    return { status: r.status, j: await r.json().catch(() => null) };
  };
  const patch = async (p, body) => (await fetch(BASE + p, { method: 'PATCH',
    headers: { cookie: sess.cookie, 'X-OpsCat-CSRF': sess.csrf, 'Content-Type': 'application/json' },
    body: JSON.stringify(body) })).status;
  const list = await get('/api/admin/inventory/exposure');
  chk('GET /api/admin/inventory/exposure lists the open ports with their verdict',
    list.status === 200 && list.j.enabled === true && list.j.allowedPorts.join() === String(OPEN_B)
    && list.j.ports.length === 2
    && list.j.ports.find((x) => x.port === OPEN_A).allowed === false
    && list.j.ports.find((x) => x.port === OPEN_B).allowed === true, JSON.stringify(list.j));
  chk('?all=1 adds the closed one', (await get('/api/admin/inventory/exposure?all=1')).j.ports.length === 3);
  chk('a per-host allowance is accepted', await patch(`/api/admin/agents/${a.id}`, { exposureAllowedPorts: [OPEN_A] }) === 200);
  chk('…and turns the finding into an allowed port for that host',
    (await get('/api/admin/inventory/exposure')).j.ports.find((x) => x.port === OPEN_A).allowed === true);
  chk('…and is readable on the agent', ((await get('/api/admin/agents')).j.find((x) => x.id === a.id) || {}).exposureAllowedPorts.join() === String(OPEN_A));
  chk('a per-host allowance that is not a list of ports is refused',
    await patch(`/api/admin/agents/${a.id}`, { exposureAllowedPorts: ['ssh'] }) === 400
    && await patch(`/api/admin/agents/${a.id}`, { exposureAllowedPorts: [0] }) === 400);
  chk('the org list is normalised on write',
    await patch('/api/admin/settings', { exposure_allowed_ports: ' 443, 22 ,80' }) === 200
    && (await get('/api/admin/inventory/exposure')).j.allowedPorts.join() === '22,80,443');
  chk('a typo in the org list is refused, not stored as "allow nothing"',
    await patch('/api/admin/settings', { exposure_allowed_ports: '22,htpp' }) === 400
    && await patch('/api/admin/settings', { exposure_checks: 'yes' }) === 400);

  // with the per-host allowance in place a re-check raises nothing new
  const b = await newAgent('exp-b');
  await agentPost(b, '/v1/agents/address', {});
  await agentPost(b, '/v1/agents/inventory', { ports: LISTENERS });
  await q.prepare('UPDATE agents SET exposure_allowed_ports = ? WHERE id = ?').run(`${OPEN_A},${OPEN_B}`, b.id);
  await exposure.tick();
  chk('a host whose open ports are all allowed raises no event',
    (await rowsOf(b)).filter((r) => r.open).length === 2 && (await events(b)).length === 0);

  // ── 6. it cannot be aimed ────────────────────────────────────────────────
  const c = await newAgent('exp-c');
  await agentPost(c, '/v1/agents/address', {});
  await agentPost(c, '/v1/agents/inventory', { ports: LISTENERS });
  delete process.env.OPSCAT_ALLOW_PRIVATE_TARGETS;          // production behaviour
  connections = 0;
  await exposure.tick();
  chk('a private address is never connected to', connections === 0 && (await rowsOf(c)).length === 0,
    `connections ${connections}`);
  // …and is not even recorded. In production a private SOURCE is a proxy hop that
  // hid the real address (every IPv6 client behind the container runtime's
  // userland proxy looks like 172.x), and storing it overwrote the host's real
  // address whenever that ping landed second.
  await q.prepare('UPDATE agent_addresses SET ip = ? WHERE agent_id = ?').run('203.0.113.7', c.id);
  const hidden = await agentPost(c, '/v1/agents/address', {});
  chk('a ping from a private source address is answered but stores nothing',
    hidden.status === 200 && hidden.j.family === null, JSON.stringify(hidden.j));
  chk('…so it cannot overwrite the address already on file',
    (await q.prepare('SELECT ip FROM agent_addresses WHERE agent_id = ?').get(c.id)).ip === '203.0.113.7');
  await q.prepare('UPDATE agent_addresses SET ip = ? WHERE agent_id = ?').run('127.0.0.1', c.id);
  process.env.OPSCAT_ALLOW_PRIVATE_TARGETS = '1';

  const d = await newAgent('exp-d');
  await agentPost(d, '/v1/agents/inventory', { ports: LISTENERS });     // inventory, but never pinged
  chk('a host with no observed address is not due at all', !(await exposure.dueAgents(50)).some((x) => Number(x.id) === Number(d.id)));
  await q.prepare('INSERT INTO agent_addresses (agent_id, family, ip, seen_at) VALUES (?, 4, ?, ?)')
    .run(d.id, '127.0.0.1', now() - 3 * 24 * 3600 * 1000);
  chk('…and neither is one whose address was last seen days ago', !(await exposure.dueAgents(50)).some((x) => Number(x.id) === Number(d.id)));

  const e = await newAgent('exp-e');
  await agentPost(e, '/v1/agents/address', {});
  await agentPost(e, '/v1/agents/inventory', { ports: null });          // the host cannot list its ports
  connections = 0;
  await exposure.tick();
  chk('ports that are not known are not guessed at', connections === 0 && (await rowsOf(e)).length === 0);

  // ── 7. switched off ──────────────────────────────────────────────────────
  await setOrgSetting(DEFAULT_ORG_ID, 'exposure_checks', '0');
  await makeDue(a);
  connections = 0;
  await exposure.tick();
  chk('an org that switched the check off is not checked', connections === 0, `connections ${connections}`);
  chk('…and the read side says so', (await get('/api/admin/inventory/exposure')).j.enabled === false);
  await setOrgSetting(DEFAULT_ORG_ID, 'exposure_checks', '1');

  // ── 8. a port that closes, and the org boundary ──────────────────────────
  await agentPost(a, '/v1/agents/inventory', { ports: [LISTENERS[1]] });   // OPEN_A no longer listed
  await makeDue(a);
  await exposure.tick();
  chk('a port the host stopped listing leaves the result', (await rowsOf(a)).map((r) => r.port).join() === String(OPEN_B));

  const otherOrg = crypto.randomUUID();
  await q.prepare(`INSERT INTO organizations (id, name, slug, plan, status, created_at)
    VALUES (?, 'Other', ?, 'free', 'active', ?)`).run(otherOrg, `other-${Date.now()}`, now());
  const f = await newAgent('exp-foreign', otherOrg);
  await agentPost(f, '/v1/agents/address', {});
  await agentPost(f, '/v1/agents/inventory', { ports: LISTENERS });
  await exposure.tick();
  chk("another org's host is checked for ITS org", (await exposure.listForOrg(otherOrg)).length === 2
    && (await events(f)).length === 2);   // its own org allows only 22, 80, 443
  chk("…and is absent from this org's list",
    !(await get('/api/admin/inventory/exposure?all=1')).j.ports.some((x) => x.agent === 'exp-foreign'));

  report();
}

main().catch(die);
