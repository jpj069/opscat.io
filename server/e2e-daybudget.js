'use strict';
/* Daily allowances that survive a restart (`src/lib/day-budget.js`).
 *
 * The mail, event and platform-speech allowances are counted in memory — the
 * check stays off the database — and written behind to `day_budgets`: the
 * DELTA every minute and on SIGTERM, read back at boot. Before that, every
 * deploy forgave the day so far, and a second app container would have given
 * each organization its allowance once per container.
 *
 * Every property here is one that fails SILENTLY. A flush that writes the
 * absolute count instead of the delta is correct with one process and halves a
 * second process's spend; a delta dropped on a failed write is a request that
 * was counted and then forgotten; a boot that never loads is the old behaviour
 * with a table nobody reads. None of them produces an error anywhere, so the
 * checks read the TABLE and the refusal, not a log.
 *
 * Two halves. The registry is driven directly (`createRegistry`), several
 * instances against one database standing in for a restart and for two
 * containers. Then the REAL app is booted in a child on :3197 — that is the
 * only way to prove `index.js` loads before it listens and that SIGTERM, which
 * is how `docker stop` ends a deploy, writes the remainder before the process
 * exits.
 *
 *   cd server && node run-e2e.js daybudget
 */
const path = require('path');
const crypto = require('crypto');
const { spawn } = require('child_process');

const { chk, report, die } = require('./e2e-lib').harness();
const { waitForServer } = require('./e2e-lib');
const q = require('./src/db/shim');
const { createRegistry, DAY_MS } = require('./src/lib/day-budget');
const { newId, now, sha256 } = require('./src/util');

const PORT = 3197;
const BASE = `http://127.0.0.1:${PORT}`;
const T = Date.UTC(2026, 11, 20, 12, 0, 0);  // a fixed noon, far from midnight
const DAY = T - (T % DAY_MS);

const rowOf = async (budget, key, day = DAY) => q.prepare(
  'SELECT n, told FROM day_budgets WHERE budget = ? AND key = ? AND day = ?').get(budget, key, day);
const nOf = async (budget, key, day = DAY) => { const r = await rowOf(budget, key, day); return r ? Number(r.n) : null; };

async function registryHalf() {
  // ── 1. the delta reaches the table, and only the delta ────────────────────
  const A = createRegistry();
  const mailA = A.dayBudget('mail');
  const org = newId();
  mailA.take(org, 3, 100, T);
  mailA.take(org, 2, 100, T);
  chk('1 nothing is written before a flush — take never touches the database', (await nOf('mail', org)) === null);
  await A.flush(T);
  chk('1 a flush writes what was taken', (await nOf('mail', org)) === 5, `${await nOf('mail', org)}`);
  const idle = await A.flush(T);
  chk('1 a second flush with nothing new adds nothing', (await nOf('mail', org)) === 5, `${await nOf('mail', org)}`);
  chk('1 …and does not even write: an idle minute costs no statement', idle.written === 0, JSON.stringify(idle));
  mailA.take(org, 4, 100, T);
  await A.flush(T);
  chk('1 the next flush adds only what came since', (await nOf('mail', org)) === 9, `${await nOf('mail', org)}`);

  // ── 2. a restart: a new process loads the day and refuses past it ─────────
  const B = createRegistry();
  const mailB = B.dayBudget('mail');
  const loaded = await B.load(T);
  chk('2 load reads today\'s rows', loaded >= 1, `${loaded}`);
  const r1 = mailB.take(org, 91, 100, T);
  chk('2 after a restart the day so far still counts (9 + 91 = 100 fits)', r1.ok && r1.used === 100, JSON.stringify(r1));
  const r2 = mailB.take(org, 1, 100, T);
  chk('2 …and one more is refused — the restart forgave nothing', !r2.ok && r2.used === 100, JSON.stringify(r2));
  const C = createRegistry();
  await C.load(T);
  const mailC = C.dayBudget('mail');   // registered AFTER load, as a lazily required module would be
  const r3 = mailC.take(org, 92, 100, T);
  chk('2 a budget registered after load() still gets its seed', !r3.ok && r3.used === 9, JSON.stringify(r3));

  // ── 3. two processes add up instead of overwriting each other ─────────────
  const P = createRegistry(); const Q = createRegistry();
  const evP = P.dayBudget('events'); const evQ = Q.dayBudget('events');
  const org2 = newId();
  evP.take(org2, 3, 1000, T);
  evQ.take(org2, 4, 1000, T);
  await P.flush(T); await Q.flush(T);
  chk('3 two processes\' spend adds up in the row (3 + 4)', (await nOf('events', org2)) === 7, `${await nOf('events', org2)}`);
  const seen = evQ.take(org2, 0, 1000, T);
  chk('3 the process that flushed last now counts the other one\'s spend too', seen.used === 7, JSON.stringify(seen));
  evP.take(org2, 1, 1000, T);
  await P.flush(T);
  const seenP = evP.take(org2, 0, 1000, T);
  chk('3 …and so does the first one after its next flush', seenP.used === 8 && (await nOf('events', org2)) === 8,
    `${seenP.used} row ${await nOf('events', org2)}`);

  // ── 4. a refusal's audit line is once a day, across a restart ─────────────
  const R = createRegistry(); const stt = R.dayBudget('stt');
  const org3 = newId();
  stt.take(org3, 2, 2, T);
  const f1 = stt.take(org3, 1, 2, T);
  const f2 = stt.take(org3, 1, 2, T);
  chk('4 the first refusal of the day says first, the second does not', f1.first === true && f2.first === false,
    `${f1.first}/${f2.first}`);
  await R.flush(T);
  chk('4 the flush records that it was told', (await rowOf('stt', org3))?.told === true, JSON.stringify(await rowOf('stt', org3)));
  const R2 = createRegistry(); const stt2 = R2.dayBudget('stt');
  await R2.load(T);
  const f3 = stt2.take(org3, 1, 2, T);
  chk('4 after a restart the same refusal is not "first" again — one audit line a day',
    !f3.ok && f3.first === false, JSON.stringify(f3));
  const R3 = createRegistry(); const stt3 = R3.dayBudget('stt');
  stt3.take(org3, 1, 10, T);                   // another process that never refused, flushing later
  await R3.flush(T);
  chk('4 a later flush from a process that was never refused does not clear the mark',
    (await rowOf('stt', org3))?.told === true, JSON.stringify(await rowOf('stt', org3)));

  // ── 5. midnight: yesterday's remainder lands in yesterday's row ───────────
  const M = createRegistry(); const mm = M.dayBudget('mail');
  const org4 = newId();
  const late = DAY + DAY_MS - 1000;          // 23:59:59
  const early = DAY + DAY_MS + 1000;         // 00:00:01 the next day
  mm.take(org4, 7, 100, late);
  const fresh = mm.take(org4, 2, 100, early);
  chk('5 a new UTC day starts from zero', fresh.ok && fresh.used === 2, JSON.stringify(fresh));
  await M.flush(early);
  chk('5 a flush after midnight writes the old day\'s rest into the old day', (await nOf('mail', org4, DAY)) === 7,
    `${await nOf('mail', org4, DAY)}`);
  chk('5 …and the new day into the new one', (await nOf('mail', org4, DAY + DAY_MS)) === 2,
    `${await nOf('mail', org4, DAY + DAY_MS)}`);

  // ── 6. a failed write keeps the delta for the next flush ──────────────────
  let broken = true;
  const flaky = { prepare: (sql) => { const st = q.prepare(sql);
    return { get: (...a) => (broken ? Promise.reject(new Error('connection terminated')) : st.get(...a)), all: (...a) => st.all(...a) }; } };
  const F = createRegistry({ q: flaky }); const fm = F.dayBudget('mail');
  const org5 = newId();
  fm.take(org5, 6, 100, T);
  const origErr = console.error; console.error = () => {};
  const res1 = await F.flush(T);
  console.error = origErr;
  chk('6 a write that fails is reported as failed', res1.failed === 1 && res1.written === 0, JSON.stringify(res1));
  chk('6 …and writes nothing', (await nOf('mail', org5)) === null);
  broken = false;
  fm.take(org5, 1, 100, T);
  await F.flush(T);
  chk('6 the next flush carries the lost delta as well (6 + 1)', (await nOf('mail', org5)) === 7, `${await nOf('mail', org5)}`);

  // ── 7. a take while a flush is in flight is not lost ──────────────────────
  // Staged, not hoped for: the write is held open until the take has landed.
  /** @type {() => void} */ let release = () => {};
  /** @type {() => void} */ let writing = () => {};
  const called = new Promise((res) => { writing = () => res(undefined); });
  const gate = new Promise((res) => { release = () => res(undefined); });
  const held = { prepare: (sql) => { const st = q.prepare(sql);
    return { get: async (...a) => { writing(); await gate; return st.get(...a); }, all: (...a) => st.all(...a) }; } };
  const W = createRegistry({ q: held }); const wm = W.dayBudget('events');
  const org6 = newId();
  wm.take(org6, 10, 1000, T);
  const inFlight = W.flush(T);
  await called;                                // the snapshot is taken, the write is open
  const mid = wm.take(org6, 5, 1000, T);       // lands between the snapshot and the write's answer
  release();
  await inFlight;
  chk('7 the in-flight flush wrote only the snapshot', (await nOf('events', org6)) === 10, `${await nOf('events', org6)}`);
  const after = wm.take(org6, 0, 1000, T);
  chk('7 the local count still includes the take that raced it', mid.ok && after.used === 15, `${after.used}`);
  await W.flush(T);
  chk('7 the next flush writes it', (await nOf('events', org6)) === 15, `${await nOf('events', org6)}`);

  // ── 8. what is not counted is not written ─────────────────────────────────
  const U = createRegistry(); const um = U.dayBudget('mail');
  const org7 = newId();
  um.take(org7, 50, -1, T);                    // community edition / unlimited tier
  await U.flush(T);
  chk('8 an unlimited allowance writes no row', (await nOf('mail', org7)) === null);
  const dup = (() => { try { U.dayBudget('mail'); return false; } catch { return true; } })();
  chk('8 a budget name can be registered once per process', dup);

  // ── 9. retention keeps a week ─────────────────────────────────────────────
  const old = newId(); const recent = newId();
  const t = now(); const today = t - (t % DAY_MS);
  await q.prepare('INSERT INTO day_budgets (budget, key, day, n) VALUES (?, ?, ?, 1), (?, ?, ?, 1)')
    .run('mail', old, today - 9 * DAY_MS, 'mail', recent, today - 2 * DAY_MS);
  await require('./src/engine/retention').prune();
  chk('9 retention removes rows older than a week', (await nOf('mail', old, today - 9 * DAY_MS)) === null);
  chk('9 …and keeps the last few days', (await nOf('mail', recent, today - 2 * DAY_MS)) === 1);
}

// ── the real app: boot loads, SIGTERM flushes ─────────────────────────────────
function bootApp() {
  const child = spawn(process.execPath, ['-e', "require('./src/index.js')"], {
    cwd: __dirname,
    env: { ...process.env, PORT: String(PORT), OPSCAT_EDITION: 'cloud', OPSCAT_SECRET: 'e2e-daybudget-secret',
      OPSCAT_ADMIN_EMAIL: 'seed-admin@e2e.test', OPSCAT_ADMIN_PASSWORD: 'seed-admin-password-1',
      MAIL_TRANSPORT: 'off', NODE_ENV: 'test' },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let out = '';
  child.stdout.on('data', (d) => { out += d; });
  child.stderr.on('data', (d) => { out += d; });
  const exited = new Promise((res) => child.on('exit', (code, signal) => res({ code, signal })));
  return { child, exited, output: () => out, killed: false };
}

async function mkOrgWithKey(plan, id = newId()) {
  await q.prepare('INSERT INTO organizations (id, name, slug, plan, created_at) VALUES (?, ?, ?, ?, ?)')
    .run(id, `budget ${id.slice(0, 8)}`, `budget-${id.slice(0, 8)}`, plan, now());
  const key = `ock_${crypto.randomBytes(20).toString('hex')}`;
  await q.prepare(`INSERT INTO api_keys (org_id, name, prefix, key_hash, scopes, created_at)
    VALUES (?, 'e2e', ?, ?, 'ingest', ?)`).run(id, key.slice(0, 12), sha256(key), now());
  return { id, key };
}

const postEvent = async (key, name) => {
  const r = await fetch(`${BASE}/v1/ingest/events`, {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'X-API-Key': key },
    body: JSON.stringify({ name, device: 'budget-dev', severity: 50 }),
  });
  return r.status;
};

async function appHalf() {
  const t = Date.now(); const today = t - (t % DAY_MS);
  // Free tier: 5 000 events a day (plans.js). Pre-spent in the TABLE, as a
  // previous process would have left it — the app has to read it to know.
  // The organizations themselves are created AFTER boot: the seed creates the
  // default organization only on a database that has none.
  const fullId = newId(); const nearlyId = newId();
  await q.prepare('INSERT INTO day_budgets (budget, key, day, n) VALUES (?, ?, ?, 5000), (?, ?, ?, 4999)')
    .run('events', fullId, today, 'events', nearlyId, today);

  const app = bootApp();
  try { await waitForServer(BASE); } catch (e) { die(`app did not boot:\n${app.output()}`); }
  const full = await mkOrgWithKey('free', fullId);
  const nearly = await mkOrgWithKey('free', nearlyId);
  const fresh = await mkOrgWithKey('free');
  app.exited.then(({ code }) => { if (!app.killed) die(`the app exited on its own (${code}):\n${app.output().slice(-3000)}`); });

  chk('10 an organization that spent its day before the restart is refused at boot', (await postEvent(full.key, 'b1')) === 429);
  const n1 = await postEvent(nearly.key, 'b2');
  const n2 = await postEvent(nearly.key, 'b3');
  chk('10 the loaded count is exact: one event left, then a refusal', n1 === 200 && n2 === 429, `${n1}/${n2}`);
  const s = [await postEvent(fresh.key, 'c1'), await postEvent(fresh.key, 'c2'), await postEvent(fresh.key, 'c3')];
  chk('10 an organization with nothing spent ingests', s.every((x) => x === 200), s.join('/'));
  chk('10 within the minute nothing has been written yet — the check never waited for the database',
    (await nOf('events', fresh.id, today)) === null);

  const t0 = Date.now();
  app.killed = true;
  app.child.kill('SIGTERM');
  const { code } = await app.exited;
  const took = Date.now() - t0;
  chk('11 SIGTERM ends the process (docker stop no longer waits for SIGKILL)', code === 143, `exit ${code}`);
  chk('11 …promptly, well inside the grace', took < 4000, `${took} ms`);
  chk('11 the shutdown wrote the minute\'s remainder', (await nOf('events', fresh.id, today)) === 3,
    `${await nOf('events', fresh.id, today)}`);
  chk('11 …and the one event the nearly-spent org took on top of the loaded 4 999', (await nOf('events', nearly.id, today)) === 5000,
    `${await nOf('events', nearly.id, today)}`);
}

(async () => {
  await registryHalf();
  await appHalf();
  report();
})().catch((e) => die(e.stack || String(e)));
