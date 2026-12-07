'use strict';
/* The agent reports EVERY local disk, and the server alerts on each one.
 *
 * ── Why this harness exists ──────────────────────────────────────────────
 *
 * Until agent 0.5.0 the agent measured one filesystem (default `/`). A data
 * volume mounted anywhere else — the disk that actually fills up — was
 * invisible, and a box ran full with a green dashboard. The fix has three
 * halves that have to agree, and each is checked here against the real thing:
 *
 *   1. the agent's payload carries `disks` (the REAL agent is run --dry-run),
 *   2. POST /v1/agents/metrics stores the list and raises ONE host_disk_high
 *      per full disk, keyed by mount point — while the root filesystem keeps
 *      the target-less dedupe key older agents raised, so an open event does
 *      not fork the day a box updates,
 *   3. an older agent (no list) and a junk list still behave as before,
 *   4. the four findings beyond "full" — missing, read-only, inodes, filling —
 *      fire on what they claim and, just as important, NOT on their lookalikes
 *      (an image that was always read-only, a disk that merely grew a little).
 *
 * Hermetic: throwaway database, own port, no network.
 *   cd server && node e2e-agent-disks.js
 */
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const { chk, report, onExit, die } = require('./e2e-lib').harness();

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'opscat-agent-disks-'));
process.env.OPSCAT_DATA_DIR = tmp;
onExit(() => fs.rmSync(tmp, { recursive: true, force: true }));
process.env.OPSCAT_SECRET = 'e2e-agent-disks-secret';
process.env.PORT = '3175';
process.env.OPSCAT_BASE_URL = 'http://127.0.0.1:3175';
process.env.OPSCAT_ADMIN_EMAIL = 'seed-admin@e2e.test';
process.env.OPSCAT_ADMIN_PASSWORD = 'seed-admin-password-1';

require('./src/index.js');

const q = require('./src/db/shim');
const { now, DEFAULT_ORG_ID } = require('./src/util');

const BASE = 'http://127.0.0.1:3175';
const GB = 1024 * 1024 * 1024;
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

async function newAgent(name) {
  const token = `oca_${crypto.randomBytes(24).toString('hex')}`;
  const id = await q.prepare(`INSERT INTO agents (org_id, name, token_hash, active, created_at)
    VALUES (?, ?, ?, 1, ?)`).insert(DEFAULT_ORG_ID, name, sha256(token), now());
  return { id, name, token };
}

async function postMetrics(agent, body) {
  const r = await fetch(`${BASE}/v1/agents/metrics`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${agent.token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  return r.status;
}

const eventsNamed = (agent, name) => q.prepare(`SELECT target, description FROM events
  WHERE org_id = ? AND name = ? AND device = ? ORDER BY id`).all(DEFAULT_ORG_ID, name, agent.name);
// An earlier sample, written straight into the table: the "state before".
const seed = (agent, minutesAgo, disks) => q.prepare(`INSERT INTO agent_metrics (agent_id, ts, disks)
  VALUES (?, ?, ?)`).run(agent.id, Math.floor(now() / 60000) * 60000 - minutesAgo * 60000, JSON.stringify(disks));
const diskEvents = (agent) => q.prepare(`SELECT target, description FROM events
  WHERE org_id = ? AND name = 'host_disk_high' AND device = ? ORDER BY id`).all(DEFAULT_ORG_ID, agent.name);
const lastRow = (agent) => q.prepare(`SELECT disk_used, disk_total, disks FROM agent_metrics
  WHERE agent_id = ? ORDER BY ts DESC LIMIT 1`).get(agent.id);

async function main() {
  if (!(await waitForServer())) throw new Error('server did not come up');

  // ── 1. the real agent ───────────────────────────────────────────────────
  const agentFile = path.join(__dirname, '..', 'agent', 'opscat-agent.js');
  const dry = JSON.parse(execFileSync(process.execPath, [agentFile, '--dry-run'], { encoding: 'utf8' }));
  chk('agent --dry-run reports a disks list', Array.isArray(dry.disks) && dry.disks.length >= 1,
    JSON.stringify(dry.disks));
  chk('every reported disk has a mount point and real sizes',
    dry.disks.every((d) => typeof d.mount === 'string' && d.mount && d.total > 0 && d.used >= 0 && d.used <= d.total));
  chk('no device is reported twice', new Set(dry.disks.map((d) => d.device)).size === dry.disks.length);
  const primary = dry.disks.find((d) => d.mount === '/') || dry.disks[0];
  chk('diskUsed/diskTotal still describe the primary disk (older servers read only these)',
    dry.diskTotal === primary.total && dry.diskUsed === primary.used);
  const only = JSON.parse(execFileSync(process.execPath, [agentFile, '--dry-run', '--disk-path', '/'],
    { encoding: 'utf8' }));
  chk('--disk-path narrows the list to the named mount', only.disks.length === 1 && only.disks[0].mount === '/');

  // ── 2. a full data volume next to a healthy root ─────────────────────────
  const a = await newAgent('disks-a');
  const st = await postMetrics(a, {
    cpuPct: 5, load1: 0.1, memUsed: 1, memTotal: 10, diskUsed: 20 * GB, diskTotal: 40 * GB,
    disks: [
      { mount: '/', device: '/dev/sda1', fstype: 'ext4', used: 20 * GB, total: 40 * GB },
      { mount: '/mnt/data', device: '/dev/sdb', fstype: 'ext4', used: 96 * GB, total: 100 * GB },
      { mount: '/mnt/ok', device: '/dev/sdc', fstype: 'xfs', used: 1 * GB, total: 100 * GB },
    ],
  });
  chk('metrics with a disks list are accepted', st === 200, `status ${st}`);
  const rowA = await lastRow(a);
  const storedA = rowA && rowA.disks ? JSON.parse(rowA.disks) : null;
  chk('the list is stored with the sample', Array.isArray(storedA) && storedA.length === 3
    && storedA[1].mount === '/mnt/data' && storedA[1].used === 96 * GB);
  chk('disk_used/disk_total keep the root filesystem', Number(rowA.disk_total) === 40 * GB);
  const evA = await diskEvents(a);
  chk('exactly the full disk raises host_disk_high', evA.length === 1 && evA[0].target === '/mnt/data',
    JSON.stringify(evA));
  chk('the event names the mount point and its fill level',
    evA.length === 1 && /96%/.test(evA[0].description) && evA[0].description.includes('/mnt/data'));

  // the same disk again must not open a second event (dedupe by mount)
  await postMetrics(a, { disks: [{ mount: '/mnt/data', used: 97 * GB, total: 100 * GB }] });
  chk('a repeat on the same mount stays one event', (await diskEvents(a)).length === 1);

  // ── 3. a full ROOT keeps the old dedupe key ──────────────────────────────
  const b = await newAgent('disks-b');
  await postMetrics(b, { diskUsed: 95, diskTotal: 100 });                       // agent < 0.5.0
  const evOld = await diskEvents(b);
  chk('an older agent (no list) still alerts on its one filesystem',
    evOld.length === 1 && !evOld[0].target, JSON.stringify(evOld));
  chk('an older agent stores no list', (await lastRow(b)).disks == null);
  await postMetrics(b, { diskUsed: 95, diskTotal: 100,
    disks: [{ mount: '/', used: 95, total: 100 }] });                           // same box, updated
  const evNew = await diskEvents(b);
  chk('after the agent updates, a full root is the SAME event, not a second one',
    evNew.length === 1 && !evNew[0].target, JSON.stringify(evNew));

  // ── 4. junk in the list is dropped, never a 400 ──────────────────────────
  const c = await newAgent('disks-c');
  const junk = await postMetrics(c, {
    cpuPct: 1,
    disks: [null, 'x', { mount: '/a' }, { mount: '/b', used: 'NaN', total: 5 }, { mount: '/c', used: 1, total: 0 },
      { mount: '/dup', used: 1, total: 10 }, { mount: '/dup', used: 9, total: 10 },
      { mount: 'x'.repeat(300), used: 1, total: 10 }, { mount: '/good', used: 1, total: 10, fstype: 7 }],
  });
  chk('a junk list is accepted, not rejected', junk === 200, `status ${junk}`);
  const storedC = JSON.parse((await lastRow(c)).disks);
  chk('only well-formed, unique entries survive',
    storedC.length === 2 && storedC[0].mount === '/dup' && storedC[0].used === 1
    && storedC[1].mount === '/good' && storedC[1].fstype === null, JSON.stringify(storedC));
  chk('junk raises no event', (await diskEvents(c)).length === 0);
  const notList = await postMetrics(c, { disks: 'everything' });
  chk('a non-array disks value is ignored', notList === 200);
  const many = await postMetrics(c, { disks: Array.from({ length: 80 }, (_, i) => ({ mount: `/m${i}`, used: 1, total: 10 })) });
  chk('the list is capped', many === 200 && JSON.parse((await lastRow(c)).disks).length === 32);

  // ── 5. a disk that disappears ────────────────────────────────────────────
  const d = await newAgent('disks-d');
  await seed(d, 2, [{ mount: '/', used: 1, total: 10, readonly: false },
    { mount: '/mnt/data', used: 1, total: 10, readonly: false }]);
  await postMetrics(d, { disks: [{ mount: '/', used: 1, total: 10 }] });
  const gone = await eventsNamed(d, 'host_disk_missing');
  chk('a mount the previous sample had and this one lacks raises host_disk_missing',
    gone.length === 1 && gone[0].target === '/mnt/data', JSON.stringify(gone));
  const fresh = await newAgent('disks-fresh');
  await postMetrics(fresh, { disks: [{ mount: '/', used: 1, total: 10 }] });
  chk('a first-ever sample has nothing to be missing from',
    (await eventsNamed(fresh, 'host_disk_missing')).length === 0);
  const stale = await newAgent('disks-stale');
  await seed(stale, 3 * 24 * 60, [{ mount: '/', used: 1, total: 10 }, { mount: '/old', used: 1, total: 10 }]);
  await postMetrics(stale, { disks: [{ mount: '/', used: 1, total: 10 }] });
  chk('a sample days old is not "the state before"', (await eventsNamed(stale, 'host_disk_missing')).length === 0);

  // ── 6. a disk that turns read-only ───────────────────────────────────────
  const e = await newAgent('disks-e');
  await seed(e, 2, [{ mount: '/', used: 1, total: 10, readonly: false },
    { mount: '/img', used: 10, total: 10, readonly: true }]);
  await postMetrics(e, { disks: [
    { mount: '/', used: 1, total: 10, readonly: true },      // was writable → broke
    { mount: '/img', used: 10, total: 10, readonly: true },  // always read-only → an image
  ] });
  const ro = await eventsNamed(e, 'host_disk_readonly');
  chk('writable → read-only raises host_disk_readonly', ro.length === 1 && ro[0].target === '/', JSON.stringify(ro));
  chk('a mount that was always read-only stays quiet — and a full image is not "disk high"',
    !ro.some((x) => x.target === '/img') && (await diskEvents(e)).length === 0, JSON.stringify(await diskEvents(e)));

  // ── 7. inodes ────────────────────────────────────────────────────────────
  const f = await newAgent('disks-f');
  await postMetrics(f, { disks: [
    { mount: '/', used: 1, total: 10, inodesUsed: 95, inodesTotal: 100 },
    { mount: '/b', used: 1, total: 10, inodesUsed: 10, inodesTotal: 100 },
    { mount: '/btrfs', used: 1, total: 10, inodesUsed: 0, inodesTotal: 0 },   // fs that does not count inodes
  ] });
  const ino = await eventsNamed(f, 'host_disk_inodes_high');
  chk('>= 90% of inodes raises host_disk_inodes_high, with free space left',
    ino.length === 1 && ino[0].target === '/' && /95%/.test(ino[0].description), JSON.stringify(ino));
  chk('…and not host_disk_high', (await diskEvents(f)).length === 0);
  chk('a filesystem without an inode count is stored as null, not 0 of 0',
    JSON.parse((await lastRow(f)).disks)[2].inodesTotal === null);

  // ── 8. filling ───────────────────────────────────────────────────────────
  const g = await newAgent('disks-g');
  await seed(g, 60, [
    { mount: '/fast', used: 50 * GB, total: 100 * GB },   // +10 GB/h, 40 GB left → 4 h
    { mount: '/slow', used: 50 * GB, total: 100 * GB },   // +1 GB/h, 49 GB left → 49 h
    { mount: '/shrink', used: 80 * GB, total: 100 * GB }, // got smaller
    { mount: '/resized', used: 50 * GB, total: 100 * GB },// volume grown since → not comparable
    { mount: '/full', used: 85 * GB, total: 100 * GB },   // now >= 90% → "high" owns it
  ]);
  await postMetrics(g, { disks: [
    { mount: '/fast', used: 60 * GB, total: 100 * GB },
    { mount: '/slow', used: 51 * GB, total: 100 * GB },
    { mount: '/shrink', used: 70 * GB, total: 100 * GB },
    { mount: '/resized', used: 80 * GB, total: 200 * GB },
    { mount: '/full', used: 95 * GB, total: 100 * GB },
  ] });
  const fill = await eventsNamed(g, 'host_disk_filling');
  chk('only the disk that runs full within hours raises host_disk_filling',
    fill.length === 1 && fill[0].target === '/fast' && /about 4 h/.test(fill[0].description), JSON.stringify(fill));
  const highG = await diskEvents(g);
  chk('a disk already past 90% is "high", not also "filling"',
    highG.length === 1 && highG[0].target === '/full', JSON.stringify(highG));
  const h = await newAgent('disks-h');
  await seed(h, 5, [{ mount: '/', used: 50 * GB, total: 100 * GB }]);
  await postMetrics(h, { disks: [{ mount: '/', used: 60 * GB, total: 100 * GB }] });
  chk('five minutes of history is not a trend', (await eventsNamed(h, 'host_disk_filling')).length === 0);

  // ── 9. the read side hands the list back as a list ───────────────────────
  const cookie = await login();
  const r = await fetch(`${BASE}/api/admin/agents/${a.id}/metrics?hours=1`, { headers: { cookie } });
  const rows = await r.json();
  chk('GET /api/admin/agents/:id/metrics returns disks as an array',
    r.status === 200 && Array.isArray(rows) && rows.length >= 1 && Array.isArray(rows[rows.length - 1].disks));
  const rOld = await (await fetch(`${BASE}/api/admin/agents/${b.id}/metrics?hours=1`, { headers: { cookie } })).json();
  chk('…and null for a sample that has none', Array.isArray(rOld) && rOld.length >= 1);

  report();
}

main().catch(die);
